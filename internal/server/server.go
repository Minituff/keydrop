// Package server is keydrop's HTTP side: the admin UI and the
// agent API.
package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/minituff/keydrop/internal/audit"
	"github.com/minituff/keydrop/internal/auth"
	"github.com/minituff/keydrop/internal/store"
)

// Config is everything the server needs that isn't in the store.
type Config struct {
	// PublicURL is the base URL people use in a browser, for links in
	// request replies and the log, e.g. https://secrets.example.com.
	PublicURL string
	// PublicURLGuess means PublicURL wasn't configured. Pairing links then
	// use the URL the agent connected to instead.
	PublicURLGuess bool
	// CookieSecure marks the session cookie Secure. Leave it on unless the UI
	// is reached over plain HTTP.
	CookieSecure bool
	// TrustedProxies are the reverse proxies allowed to set X-Forwarded-For.
	TrustedProxies []netip.Prefix
	// ResetAdmin forces setup mode even if an admin exists.
	ResetAdmin bool
	// Version is the server's build version. Agents get it in the
	// X-Keydrop-Version header so the CLI can warn about a mismatch.
	Version string
	// Commit (full hash), CommitTime (RFC 3339) and RepoURL say where the
	// build came from. Settings shows them; any may be empty.
	Commit, CommitTime, RepoURL string
	// CLI are the CLI builds the server hands out (LoadCLI).
	CLI []CLIBuild
	// CertPin and KeyPin identify keydrop's own self-signed certificate:
	// the CLI pins the certificate, curl pins the key. Empty otherwise.
	CertPin, KeyPin string
	// DirectURL reaches keydrop itself rather than through a proxy, for the
	// pinned install command, e.g. https://10.0.0.5:8443.
	DirectURL string
	// AlertWebhook is where canary alerts are POSTed, unless one is set in
	// Settings. Empty: no alerts without one. It's never logged or shown.
	AlertWebhook string
	// AlertFormat (KEYDROP_ALERT_FORMAT) is the body's shape for whichever
	// webhook is in use: auto (or ""), discord, slack or text.
	AlertFormat string
	// AlertInbox (KEYDROP_ALERT_INBOX) also sends a short notice to the
	// webhook when something starts waiting for the admin: a pairing, a
	// key request, a renewal or a flag. It's the default: once the admin
	// turns Inbox alerts on or off in Settings, that wins.
	AlertInbox bool
	// Now replaces the clock; nil is time.Now. Only the e2e tests' build
	// (tag e2eclock) sets it.
	Now func() time.Time
}

const (
	sessionIdle     = time.Hour
	sessionAbsolute = 8 * time.Hour
	maxBody         = 128 << 10
)

type session struct {
	csrf    string
	created time.Time
	seen    time.Time
	// newTOTP is the seed shown while turning the authenticator on, kept
	// until the first code from it is confirmed.
	newTOTP []byte
	// dups are duplicate-value warnings from the last save, shown once on
	// the next page (see takeDups). References only, never values.
	dups []store.Duplicate
}

// Server implements http.Handler.
type Server struct {
	cfg          Config
	store        *store.Store
	audit        *audit.Log
	limiter      *auth.Limiter
	setupLimiter *auth.Limiter
	mux          *http.ServeMux
	patterns     []string // every route registered on mux, in order (routes)
	now          func() time.Time
	deviceKey    []byte // signs device cookies (see deviceID)
	started      time.Time

	mu       sync.Mutex
	sessions map[string]*session
	// credGen counts changes to the admin's credentials. A login that began
	// before one mustn't end in a session: checking a password takes long
	// enough for the change to land in between. Guarded by mu.
	credGen uint64

	setupMu   sync.Mutex
	setupCode string // empty when setup isn't open
	setupSeed []byte

	pairMu   sync.Mutex
	pairings map[string]*pairing // by ID

	noisyMu sync.Mutex
	noisy   noisyEvents

	// annotations rate-limits flags, statuses and notes per token.
	annotations *rateLimit
	// writes rate-limits puts and requests per token.
	writes *rateLimit
	// reveals rate-limits reveals and acks per token, together.
	reveals *rateLimit
	// renewals rate-limits renewal requests and status checks, collects
	// collecting a renewed token, each per token and address.
	renewals *rateLimit
	collects *rateLimit
	// polls rate-limits the unauthenticated pairing poll per address group.
	polls *rateLimit
	// alerts sends canary alerts to AlertWebhook.
	alerts *alerter

	// expiryMarks is what the expiry check has announced, by ref; see
	// expiryalert.go. expiryKick asks RunBackground for a check now.
	expiryMu    sync.Mutex
	expiryMarks map[string]expiryMark
	expiryKick  chan struct{}
}

// noisyEvents throttles the audit events an unauthenticated client can
// cause, so a host on the network can't fill the disk with them.
type noisyEvents struct {
	byKey        map[string]*noisyKey // address group + action
	window       time.Time            // start of the current global minute
	count        int                  // recorded in this minute
	suppressedGl int                  // left out by the global cap
}

type noisyKey struct {
	last       time.Time
	suppressed int
}

// annotationsPerHour is how many flags, statuses and notes one token may
// send an hour.
const annotationsPerHour = 60

// writesPerHour is how many puts and requests (together) one token may
// send an hour: plenty for provisioning, too few to churn the history.
const writesPerHour = 200

// revealsPerHour is how many reveals and acks (together) one token may send
// an hour. Each one writes an entry to the main audit log, so without a
// limit a token could push the record of what it read out of the Log page
// and, in time, off the disk. 1200 is 20 a minute: far more than an agent
// using its keys needs, and few enough that the log's rotated files keep
// days of it. Acks count against the same budget because they write to the
// same log; one budget for both means no mix of the two gets past it.
const revealsPerHour = 1200

// pollsPerMinute is how many pairing polls an address group may send a
// minute: the CLI sends 30, and a group can have 8 requests waiting.
const pollsPerMinute = 300

const (
	noisyPerKey    = time.Minute // one recorded event per address and action
	noisyPerMinute = 60          // and at most this many overall
	// maxNoisyKeys is how many address-and-action keys noisyEvents holds
	// before it drops the idle ones.
	maxNoisyKeys = 10000
)

// New builds a Server. If no admin exists yet (or ResetAdmin is set) it
// opens setup and logs a one-time setup code.
func New(cfg Config, st *store.Store, al *audit.Log) *Server {
	s := &Server{
		cfg: cfg, store: st, audit: al,
		limiter: auth.NewLimiter(), setupLimiter: auth.NewLimiter(),
		mux: http.NewServeMux(), now: time.Now, sessions: map[string]*session{},
		pairings: map[string]*pairing{}, deviceKey: st.DeriveKey("device cookie"),
		annotations: newRateLimit(annotationsPerHour, time.Hour),
		writes:      newRateLimit(writesPerHour, time.Hour),
		reveals:     newRateLimit(revealsPerHour, time.Hour),
		renewals:    newRateLimit(renewalsPerHour, time.Hour),
		collects:    newRateLimit(collectsPerHour, time.Hour),
		polls:       newRateLimit(pollsPerMinute, time.Minute),
		alerts:      newAlerter(cfg.AlertWebhook),
		expiryKick:  make(chan struct{}, 1),
	}
	s.alerts.format = cfg.AlertFormat
	if cfg.Now != nil {
		s.now = cfg.Now
	}
	s.started = s.now()
	// A webhook set in Settings wins over KEYDROP_ALERT_WEBHOOK.
	switch u, _, err := st.AlertWebhook(); {
	case err != nil:
		log.Printf("canary alerts: %v; using KEYDROP_ALERT_WEBHOOK instead", err)
	case u != "":
		s.alerts.setURL(u)
		log.Printf("canary alerts: webhook set in Settings")
	}
	if s.alerts.configured() {
		go s.alerts.destination(false) // so Settings needn't wait for it
	}
	switch on, chosen := s.inboxAlertsOn(); {
	case on && s.alerts.configured():
		log.Printf("Inbox alerts: on (%s)", inboxSource(chosen))
	case on:
		log.Printf("Inbox alerts are on (%s) but need an alert webhook: add one in Settings or set KEYDROP_ALERT_WEBHOOK", inboxSource(chosen))
	case chosen && cfg.AlertInbox:
		log.Printf("Inbox alerts: off (turned off in Settings, which wins over KEYDROP_ALERT_INBOX)")
	}
	if !st.AdminConfigured() || cfg.ResetAdmin {
		if st.AdminConfigured() {
			// Left set, this reopens setup on every restart, so anyone who
			// can read this log could replace the admin login.
			log.Printf("WARNING: admin setup is open although an admin exists, because KEYDROP_RESET_ADMIN is set. Anyone who can read this log can use the code below to replace the admin login. Remove KEYDROP_RESET_ADMIN as soon as setup is done, and restart.")
		}
		s.setupCode = newSetupCode()
		s.setupSeed = auth.NewTOTPSecret()
		base := strings.TrimRight(cfg.PublicURL, "/")
		log.Printf("admin setup is open. Go to %s/setup and enter the setup code %s", base, displayCode(s.setupCode))
		log.Printf("or open %s/setup?code=%s", base, s.setupCode)
		log.Printf("(the code works once, and only proves you can read this log; a restart before setup makes a new one)")
	}
	s.revokeUncollected(s.now()) // paired tokens orphaned by a restart
	s.routes()
	return s
}

// Setup codes avoid 0/O and 1/I, which are easy to mistype from a log.
const setupAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// newSetupCode returns 6 characters (30 bits). It only has to stop someone
// else on the network claiming an empty install, and guesses are
// rate-limited, so it's short enough to type from a phone.
func newSetupCode() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = setupAlphabet[b[i]&31] // 32 symbols, so no modulo bias
	}
	return string(b)
}

// displayCode splits a code as ABC-DEF for reading.
func displayCode(c string) string { return c[:3] + "-" + c[3:] }

// normalizeCode accepts lower case, spaces and dashes.
func normalizeCode(c string) string {
	return strings.NewReplacer("-", "", " ", "").Replace(strings.ToUpper(strings.TrimSpace(c)))
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// routeList registers routes on the server's mux and keeps each pattern in
// s.patterns, so a test can check docs/openapi.json against the routes the
// server actually serves.
type routeList struct{ s *Server }

func (l routeList) HandleFunc(pattern string, h http.HandlerFunc) {
	l.s.mux.HandleFunc(pattern, h)
	l.s.patterns = append(l.s.patterns, pattern)
}

func (s *Server) routes() {
	m := routeList{s}
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	m.HandleFunc("GET /static/style.css", s.handleCSS)
	m.HandleFunc("GET /install.sh", s.handleInstallScript)
	m.HandleFunc("GET /cli/{file}", s.handleCLI)
	m.HandleFunc("GET /setup.md", s.handleSetupGuide)

	m.HandleFunc("GET /setup", s.handleSetupForm)
	m.HandleFunc("POST /setup", s.handleSetup)
	m.HandleFunc("GET /login", s.handleLoginForm)
	m.HandleFunc("POST /login", s.handleLogin)
	m.HandleFunc("POST /logout", s.admin(s.handleLogout))

	m.HandleFunc("GET /{$}", s.admin(s.handleDashboard))
	m.HandleFunc("GET /new", s.admin(s.handleNew))
	m.HandleFunc("GET /inbox", s.admin(s.handleInbox))
	m.HandleFunc("POST /secrets", s.admin(s.handleCreateSecret))
	m.HandleFunc("GET /secret/{ns}/{name}", s.admin(s.handleSecret))
	m.HandleFunc("POST /secret/{ns}/{name}/value", s.admin(s.handleSetValue))
	m.HandleFunc("POST /secret/{ns}/{name}/meta", s.admin(s.handleSetMeta))
	m.HandleFunc("POST /secret/{ns}/{name}/rollback", s.admin(s.handleRollback))
	m.HandleFunc("POST /secret/{ns}/{name}/restore/{id}", s.admin(s.handleRestore))
	m.HandleFunc("POST /secret/{ns}/{name}/delete", s.admin(s.handleDelete))
	m.HandleFunc("POST /secret/{ns}/{name}/status", s.admin(s.handleSetStatus))
	m.HandleFunc("POST /secret/{ns}/{name}/flags/{id}/resolve", s.admin(s.handleResolveFlag))
	m.HandleFunc("POST /secret/{ns}/{name}/notes/{id}/approve", s.admin(s.handleApproveNote))
	m.HandleFunc("POST /secret/{ns}/{name}/notes/{id}/remove", s.admin(s.handleRemoveNote))
	m.HandleFunc("POST /secret/{ns}/{name}/proposal/approve", s.admin(s.handleApproveProposal))
	m.HandleFunc("POST /secret/{ns}/{name}/proposal/reject", s.admin(s.handleRejectProposal))
	m.HandleFunc("GET /tokens", s.admin(s.handleTokens))
	m.HandleFunc("GET /tokens/setup", s.admin(s.handleAgentSetup))
	m.HandleFunc("GET /tokens/new", s.admin(s.handleNewAgent))
	m.HandleFunc("GET /token/{name}", s.admin(s.handleToken))
	m.HandleFunc("POST /tokens", s.admin(s.handleCreateToken))
	m.HandleFunc("POST /tokens/{name}/revoke", s.admin(s.handleRevokeToken))
	m.HandleFunc("POST /tokens/{name}/sources", s.admin(s.handleTokenSources))
	m.HandleFunc("POST /tokens/{name}/namespaces", s.admin(s.handleTokenNamespaces))
	m.HandleFunc("POST /tokens/{name}/permission", s.admin(s.handleTokenPermission))
	m.HandleFunc("POST /tokens/{name}/selfupgrade", s.admin(s.handleTokenSelfUpgrade))
	m.HandleFunc("POST /tokens/{name}/renew", s.admin(s.handleRenewToken))
	m.HandleFunc("POST /tokens/{name}/renewal/decline", s.admin(s.handleDeclineRenewal))
	m.HandleFunc("POST /secret/{ns}/{name}/canary", s.admin(s.handleSetCanary))
	m.HandleFunc("POST /secret/{ns}/{name}/limit", s.admin(s.handleSetLimit))
	m.HandleFunc("POST /canary/{id}/dismiss", s.admin(s.handleDismissCanary))
	m.HandleFunc("POST /settings/canary", s.admin(s.handleCanarySettings))
	m.HandleFunc("POST /settings/alert-test", s.admin(s.handleAlertTest))
	m.HandleFunc("POST /settings/alert-webhook", s.admin(s.handleAlertWebhook))
	m.HandleFunc("POST /settings/alert-webhook/remove", s.admin(s.handleAlertWebhookRemove))
	m.HandleFunc("POST /settings/alert-inbox", s.admin(s.handleAlertInbox))
	m.HandleFunc("POST /settings/alert-expiry", s.admin(s.handleAlertExpiry))
	m.HandleFunc("GET /pair/{id}", s.admin(s.handlePair))
	m.HandleFunc("POST /pair/{id}/approve", s.admin(s.handlePairApprove))
	m.HandleFunc("POST /pair/{id}/deny", s.admin(s.handlePairDeny))
	m.HandleFunc("POST /secret/{ns}/{name}/reveal", s.admin(s.handleReveal))
	m.HandleFunc("GET /audit", s.admin(s.handleAudit))
	m.HandleFunc("GET /settings", s.admin(s.handleSettings))
	m.HandleFunc("POST /settings/totp/start", s.admin(s.handleTOTPStart))
	m.HandleFunc("POST /settings/totp/on", s.admin(s.handleTOTPOn))
	m.HandleFunc("POST /settings/totp/off", s.admin(s.handleTOTPOff))
	m.HandleFunc("POST /settings/password", s.admin(s.handlePassword))
	m.HandleFunc("POST /settings/autogroups", s.admin(s.handleAutoGroups))
	m.HandleFunc("POST /settings/theme", s.admin(s.handleTheme))
	m.HandleFunc("GET /groups", s.admin(s.handleGroups))
	m.HandleFunc("POST /groups", s.admin(s.handleCreateGroup))
	m.HandleFunc("POST /groups/promote", s.admin(s.handlePromoteGroup))
	m.HandleFunc("POST /groups/{ns}/{slug}", s.admin(s.handleUpdateGroup))
	m.HandleFunc("POST /groups/{ns}/{slug}/delete", s.admin(s.handleDeleteGroup))
	m.HandleFunc("POST /secret/{ns}/{name}/group", s.admin(s.handleSetEntryGroup))
	m.HandleFunc("POST /requests/fill", s.admin(s.handleFillRequests))
	m.HandleFunc("POST /requests/reject", s.admin(s.handleRejectRequests))

	m.HandleFunc("POST /api/v1/pair", s.apiPairStart) // no token yet: the admin approves
	m.HandleFunc("POST /api/v1/pair/poll", s.apiPairPoll)
	m.HandleFunc("GET /api/v1/whoami", s.agent(s.apiWhoami))
	m.HandleFunc("POST "+upgradePath, s.agent(s.apiCLIUpgrade))
	// The only endpoints an expired token may use, within RenewalGrace.
	m.HandleFunc("POST /api/v1/token/renew", s.agentRenewal(s.apiRenew))
	m.HandleFunc("GET /api/v1/token/renew", s.agentRenewal(s.apiRenewStatus))
	m.HandleFunc("POST /api/v1/token/collect", s.agentRenewal(s.apiCollect))
	m.HandleFunc("GET /api/v1/secrets", s.agent(s.apiList))
	m.HandleFunc("GET /api/v1/secrets/{ns}/{name}", s.agent(s.apiGet))
	m.HandleFunc("PUT /api/v1/secrets/{ns}/{name}", s.agent(s.apiPut))
	m.HandleFunc("POST /api/v1/secrets/{ns}/{name}/reveal", s.agent(s.apiReveal))
	m.HandleFunc("POST /api/v1/secrets/{ns}/{name}/ack", s.agent(s.apiAck))
	m.HandleFunc("POST /api/v1/requests", s.agent(s.apiRequest))
	m.HandleFunc("POST /api/v1/requests/batch", s.agent(s.apiRequestBatch))
	m.HandleFunc("GET /api/v1/expiring", s.agent(s.apiExpiring))
	m.HandleFunc("GET /api/v1/history", s.agent(s.apiHistory))
	m.HandleFunc("POST /api/v1/secrets/{ns}/{name}/flag", s.agent(s.apiFlag))
	m.HandleFunc("POST /api/v1/secrets/{ns}/{name}/status", s.agent(s.apiStatus))
	m.HandleFunc("POST /api/v1/secrets/{ns}/{name}/notes", s.agent(s.apiNote))
}

// ServeHTTP adds security headers and a body limit to every response.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if s.cfg.CookieSecure {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	s.mux.ServeHTTP(w, r)
}

// noisyEvent records an event that an unauthenticated request can cause
// (a bad token, a pairing request, a failed login): at most one a minute
// per address (IPv6: per /64) and action, and 60 a minute overall. What's
// left out is counted, and the next recorded event says how many.
func (s *Server) noisyEvent(r *http.Request, actor, action, target, detail string) {
	s.throttledEvent(r, actor, action, target, detail, true)
}

// throttledEvent is noisyEvent's limit for any event. unauth says which log
// it goes to: the separate unauthenticated one, or the main one.
func (s *Server) throttledEvent(r *http.Request, actor, action, target, detail string, unauth bool) {
	ip := s.clientIP(r)
	now := s.now()
	key := sourceGroup(ip) + " " + action
	s.noisyMu.Lock()
	n := &s.noisy
	if n.byKey == nil {
		n.byKey = map[string]*noisyKey{}
	}
	if now.Sub(n.window) >= time.Minute {
		n.window, n.count = now, 0
	}
	k := n.byKey[key]
	if k != nil && now.Sub(k.last) < noisyPerKey {
		k.suppressed++
		s.noisyMu.Unlock()
		return
	}
	if n.count >= noisyPerMinute {
		n.suppressedGl++
		s.noisyMu.Unlock()
		return
	}
	if len(n.byKey) > maxNoisyKeys {
		// Drop every key idle past its window, even one with events left
		// out: otherwise a client cycling addresses, two requests each,
		// grows the map without bound. Its count moves to the global one,
		// so the next recorded event still says how many weren't logged.
		for kk, v := range n.byKey {
			if now.Sub(v.last) >= noisyPerKey {
				n.suppressedGl += v.suppressed
				delete(n.byKey, kk)
			}
		}
	}
	if k == nil {
		k = &noisyKey{}
		n.byKey[key] = k
	}
	extra := ""
	if k.suppressed > 0 {
		extra = fmt.Sprintf("+%d more like this from this address not logged", k.suppressed)
	}
	if n.suppressedGl > 0 {
		if extra != "" {
			extra += "; "
		}
		extra += fmt.Sprintf("+%d other unauthenticated events not logged (rate limit)", n.suppressedGl)
	}
	k.last, k.suppressed = now, 0
	n.count++
	n.suppressedGl = 0
	s.noisyMu.Unlock()
	if extra != "" {
		if detail != "" {
			detail = extra + "; " + detail // first, so clipping keeps it
		} else {
			detail = extra
		}
	}
	s.audit.Add(audit.Event{Actor: actor, Action: action, Target: target, Detail: detail, IP: s.clientIP(r), Unauthenticated: unauth})
}

// clientIP is the remote address, or the first untrusted hop in
// X-Forwarded-For when the request came through a trusted proxy. Every
// X-Forwarded-For line counts: a proxy that adds its own line rather than
// appending to the client's must not let the client's line decide.
//
// A hop comes back in canonical form (lower case, compressed, IPv4-mapped
// unmapped) with any zone dropped: the hop is text the client may have
// written, an IPv6 zone is free text (fe80::1%<anything>) and means nothing
// on another host, and one address spelled several ways mustn't count as
// several clients. The direct peer is left as the kernel gave it: already
// canonical, and its zone, if any, is the real interface.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !s.trusted(addr) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		a, err := netip.ParseAddr(hop)
		if err != nil {
			break
		}
		a = a.Unmap().WithZone("")
		if !s.trusted(a) {
			return a.String()
		}
	}
	return host
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// ---- sessions ----

func (s *Server) cookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-keydrop" // browser enforces Secure, Path=/ and no Domain
	}
	return "keydrop"
}

func (s *Server) newSession(w http.ResponseWriter) {
	s.mu.Lock()
	gen := s.credGen
	s.mu.Unlock()
	s.newSessionSince(w, gen)
}

// credentialGen is what a login notes before it checks anything.
func (s *Server) credentialGen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.credGen
}

// credentialsChanged records a change to the admin's password or
// authenticator, after the store has it.
func (s *Server) credentialsChanged() {
	s.mu.Lock()
	s.credGen++
	s.mu.Unlock()
}

// newSessionSince makes a session unless the credentials changed since gen,
// and says which. The check and the insert share the lock, and a change
// counts before it clears sessions, so a login either fails here or leaves
// a session that the change then clears.
func (s *Server) newSessionSince(w http.ResponseWriter, gen uint64) bool {
	id := randomString(32)
	now := s.now()
	s.mu.Lock()
	if s.credGen != gen {
		s.mu.Unlock()
		return false
	}
	s.sessions[id] = &session{csrf: randomString(24), created: now, seen: now}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: id, Path: "/", HttpOnly: true,
		Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionAbsolute / time.Second),
	})
	return true
}

func (s *Server) currentSession(r *http.Request) (string, *session) {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return "", nil
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, se := range s.sessions { // drop expired sessions as we go
		if now.Sub(se.seen) > sessionIdle || now.Sub(se.created) > sessionAbsolute {
			delete(s.sessions, id)
		}
	}
	se, ok := s.sessions[c.Value]
	if !ok {
		return "", nil
	}
	se.seen = now
	return c.Value, se
}

func (s *Server) endSession(w http.ResponseWriter, id string) {
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
}

// ---- appearance ----

// themes are the Appearance choices; "system" follows the device and is
// the default. The choice is a cookie, so it's per browser.
var themes = []string{"system", "light", "dark"}

func (s *Server) themeCookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-keydrop-theme"
	}
	return "keydrop-theme"
}

// theme is this browser's choice: "light", "dark" or "" for system.
func (s *Server) theme(r *http.Request) string {
	if c, err := r.Cookie(s.themeCookieName()); err == nil && (c.Value == "light" || c.Value == "dark") {
		return c.Value
	}
	return ""
}

func (s *Server) handleTheme(w http.ResponseWriter, r *http.Request, _ string, _ *session) {
	t := r.PostFormValue("theme")
	if !slices.Contains(themes, t) {
		http.Error(w, "theme: system, light or dark", http.StatusBadRequest)
		return
	}
	c := &http.Cookie{Name: s.themeCookieName(), Value: t, Path: "/", HttpOnly: true,
		Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: int(deviceTTL / time.Second)}
	if t == "system" {
		c.Value, c.MaxAge = "", -1
	}
	http.SetCookie(w, c)
	http.Redirect(w, r, "/settings?msg=theme#appearance", http.StatusSeeOther)
}

// ---- device cookies ----

// A device cookie marks a browser that has logged in before. It grants
// nothing: it only lets that browser keep trying to log in while someone
// else on the network has used up the global failed-login limit. It's
// signed with a key derived from the master key, so it survives restarts.
const deviceTTL = 365 * 24 * time.Hour

func (s *Server) deviceCookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-keydrop-device"
	}
	return "keydrop-device"
}

func (s *Server) deviceMAC(b []byte) []byte {
	m := hmac.New(sha256.New, s.deviceKey)
	m.Write(b)
	return m.Sum(nil)
}

// deviceID returns the ID in a valid, unexpired device cookie, or "".
func (s *Server) deviceID(r *http.Request) string {
	c, err := r.Cookie(s.deviceCookieName())
	if err != nil {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 16+8+32 || !hmac.Equal(s.deviceMAC(raw[:24]), raw[24:]) {
		return ""
	}
	if s.now().Unix() > int64(binary.BigEndian.Uint64(raw[16:24])) {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw[:16])
}

// setDeviceCookie marks this browser as one that has logged in.
func (s *Server) setDeviceCookie(w http.ResponseWriter) {
	raw := make([]byte, 24, 56)
	if _, err := rand.Read(raw[:16]); err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint64(raw[16:], uint64(s.now().Add(deviceTTL).Unix()))
	raw = append(raw, s.deviceMAC(raw)...)
	http.SetCookie(w, &http.Cookie{
		Name: s.deviceCookieName(), Value: base64.RawURLEncoding.EncodeToString(raw), Path: "/",
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode,
		MaxAge: int(deviceTTL / time.Second),
	})
}

// tryLogin reserves a password attempt. A browser that has logged in
// before is counted on its own and exempt from the global limit, so others
// failing can't lock it out; anyone else is counted by address.
func (s *Server) tryLogin(r *http.Request) (*auth.Attempt, error) {
	if dev := s.deviceID(r); dev != "" {
		return s.limiter.Try("device:"+dev, true, s.now())
	}
	return s.limiter.Try("ip:"+s.clientIP(r), false, s.now())
}

type adminHandler func(w http.ResponseWriter, r *http.Request, sid string, se *session)

// admin requires a logged-in session, and on POST a matching CSRF token and
// no cross-site fetch.
func (s *Server) admin(h adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sid, se := s.currentSession(r)
		if se == nil {
			if s.setupOpen() {
				http.Redirect(w, r, "/setup", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(se.csrf)) != 1 {
				http.Error(w, "form expired, go back and reload the page", http.StatusForbidden)
				return
			}
		}
		h(w, r, sid, se)
	}
}

func (s *Server) setupOpen() bool {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	return s.setupCode != ""
}
