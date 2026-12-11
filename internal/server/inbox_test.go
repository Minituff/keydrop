package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/minituff/keydrop/internal/store"
)

func TestInbox(t *testing.T) {
	h := newHarness(t)
	h.setup()
	tok := h.createToken("bot", "lab")
	h.st.PutValue("lab", "CF", []byte("cf-secret-value"), nil)

	// Empty: it teaches how requests arrive, and the dashboard has no bar.
	_, body := h.get("/inbox")
	if !strings.Contains(body, "keydrop request NAME") || strings.Contains(body, `class="n"`) {
		t.Fatal("empty inbox should explain itself and show no count")
	}
	if _, dash := h.get("/"); strings.Contains(dash, "need you") {
		t.Fatal("attention bar with nothing waiting")
	}

	// A request, a batch, and a flag.
	h.api("POST", "/api/v1/requests", tok, map[string]string{"name": "ONE_KEY"})
	h.api("POST", "/api/v1/requests/batch", tok, map[string]any{"namespace": "lab", "names": []string{"ROUTER_KEY", "ROUTER_SECRET"}, "group": "Router"})
	h.api("POST", "/api/v1/secrets/lab/CF/flag", tok, map[string]string{"reason": "returns 401"})

	_, body = h.get("/inbox")
	for _, want := range []string{`name="value.ONE_KEY"`, `<details class="card req `, `name="value.ROUTER_SECRET"`, `name="paste"`, `name="group" value="yes"`, "Save all", "returns 401", "agent-written", `<span class="n">3</span>`} {
		if !strings.Contains(body, want) {
			t.Fatalf("inbox lacks %s", want)
		}
	}

	// The dashboard counts them but no longer carries the fill forms.
	_, dash := h.get("/")
	if !strings.Contains(dash, "3 things need you") || !strings.Contains(dash, `href="/inbox"`) {
		t.Fatal("dashboard lacks the attention bar")
	}
	for _, not := range []string{`name="value.ONE_KEY"`, `name="paste"`, "returns 401"} {
		if strings.Contains(dash, not) {
			t.Fatalf("dashboard still shows %s", not)
		}
	}
	if strings.Contains(dash, "cf-secret-value") {
		t.Fatal("secret value on the dashboard")
	}

	// A failed fill lands back on the inbox with the error.
	code, body := h.form("/requests/fill", url.Values{"namespace": {"lab"}, "name": {"ROUTER_KEY", "ROUTER_SECRET"}, "paste": {"nonsense"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `name="paste"`) {
		t.Fatalf("failed fill: %d", code)
	}
}

func TestInboxAdminOnly(t *testing.T) {
	h := newHarness(t)
	h.setup()
	tok := h.createToken("bot", "lab")
	for _, p := range []string{"/inbox", "/new"} {
		anon := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := anon.Get(h.ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Fatalf("%s anonymous: %d %s", p, resp.StatusCode, resp.Header.Get("Location"))
		}
		req, _ := http.NewRequest("GET", h.ts.URL+p, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err = anon.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("%s reachable with an agent token", p)
		}
	}
}

func TestNewPageAndSearch(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.st.PutValue("lab", "ALPHA_KEY", []byte("v1"), &store.Meta{Description: "first"})
	h.st.PutValue("lab", "BETA_KEY", []byte("v2"), nil)
	_, body := h.get("/new")
	if !strings.Contains(body, `action="/secrets"`) || !strings.Contains(body, `name="value"`) {
		t.Fatal("new page lacks the form")
	}
	_, dash := h.get("/")
	if strings.Contains(dash, `action="/secrets"`) {
		t.Fatal("add form still on the dashboard")
	}
	_, found := h.get("/?q=alpha")
	if !strings.Contains(found, "ALPHA_KEY") || strings.Contains(found, "BETA_KEY") {
		t.Fatal("search did not filter")
	}
	if _, none := h.get("/?q=zzz"); !strings.Contains(none, "Nothing matches") {
		t.Fatal("no empty search state")
	}
	if _, empty := (func() (int, string) { h2 := newHarness(t); h2.setup(); return h2.get("/") })(); !strings.Contains(empty, "No secrets yet") {
		t.Fatal("no empty state")
	}
}

// Pages link to the stylesheet by content version, so an upgrade reaches
// browsers that cached the old one; only that exact URL is cached for long.
func TestStylesheetVersioned(t *testing.T) {
	h := newHarness(t)
	h.setup()
	_, body := h.get("/")
	link := `href="/static/style.css?v=` + cssVersion + `"`
	if len(cssVersion) != 12 || !strings.Contains(body, link) {
		t.Fatalf("page lacks %s", link)
	}
	for v, want := range map[string]string{cssVersion: "immutable", "old": "no-cache", "": "no-cache"} {
		resp, err := h.web.Get(h.ts.URL + "/static/style.css?v=" + v)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, want) || resp.StatusCode != http.StatusOK {
			t.Fatalf("v=%q: %d %q, want %s", v, resp.StatusCode, cc, want)
		}
	}
}

// Saving a request card approves the description the agent proposed with
// it, when the box is left ticked; Reject drops the whole card.
func TestInboxOneStepApproveAndReject(t *testing.T) {
	h := newHarness(t)
	h.setup()
	tok := h.createToken("bot", "lab")
	h.api("POST", "/api/v1/requests", tok, map[string]string{"name": "ONE_KEY", "description": "deploy key for the router"})
	h.api("POST", "/api/v1/requests/batch", tok, map[string]any{"namespace": "lab", "names": []string{"TWO_KEY", "TWO_SECRET"}, "description": "two api"})

	_, body := h.get("/inbox")
	sec, _ := h.st.GetSecret("lab", "ONE_KEY")
	version := sec.Ext.Proposal.Version()
	for _, want := range []string{`name="approvedesc" value="yes" checked`, `name="proposal.ONE_KEY" value="` + version + `"`, `form="reject-request-lab-ONE_KEY"`, `action="/requests/reject"`, "Reject all"} {
		if !strings.Contains(body, want) {
			t.Fatalf("inbox lacks %s", want)
		}
	}

	// Saving with the box ticked approves the description in the same step:
	// nothing is left to review.
	code, _ := h.form("/requests/fill", url.Values{"namespace": {"lab"}, "name": {"ONE_KEY"}, "value.ONE_KEY": {"one-value"}, "approvedesc": {"yes"}, "proposal.ONE_KEY": {version}})
	if code != http.StatusSeeOther {
		t.Fatalf("fill: %d", code)
	}
	sec, _ = h.st.GetSecret("lab", "ONE_KEY")
	if sec.Pending || sec.Description != "deploy key for the router" || sec.Ext == nil || sec.Ext.Proposal != nil || sec.Ext.DescriptionBy != "bot" {
		t.Fatalf("after fill: %+v %+v", sec, sec.Ext)
	}
	if !h.auditHas("secret.proposal.approve", "with the value") {
		t.Fatal("approval not audited")
	}
	if _, body = h.get("/inbox"); strings.Contains(body, "description to approve") {
		t.Fatal("description still waiting after saving with approval")
	}

	// Reject all: both requests go, it's audited, and the inbox is empty.
	code, body = h.form("/requests/reject", url.Values{"namespace": {"lab"}, "name": {"TWO_KEY", "TWO_SECRET"}})
	if code != http.StatusSeeOther || !strings.Contains(body, "Rejected.") || !strings.Contains(body, "Nothing needs you") {
		t.Fatalf("reject: %d", code)
	}
	for _, n := range []string{"TWO_KEY", "TWO_SECRET"} {
		if _, ok := h.st.GetSecret("lab", n); ok {
			t.Fatalf("%s still there", n)
		}
	}
	if !h.auditHas("secret.delete", "rejected request from bot") {
		t.Fatal("reject not audited")
	}
	// Again, or on a key with a value: refused, nothing deleted.
	if code, _ := h.form("/requests/reject", url.Values{"namespace": {"lab"}, "name": {"TWO_KEY"}}); code != http.StatusConflict {
		t.Fatalf("stale reject: %d", code)
	}
	if code, _ := h.form("/requests/reject", url.Values{"namespace": {"lab"}, "name": {"ONE_KEY"}}); code != http.StatusConflict {
		t.Fatalf("reject of a filled key: %d", code)
	}
	if _, ok := h.st.GetSecret("lab", "ONE_KEY"); !ok {
		t.Fatal("a filled key was deleted")
	}
}

// Unticking the box, or a proposal changed since the page was shown,
// saves the value and leaves the description waiting.
func TestInboxFillLeavesDescriptionWaiting(t *testing.T) {
	h := newHarness(t)
	h.setup()
	tok := h.createToken("bot", "lab")
	h.api("POST", "/api/v1/requests", tok, map[string]string{"name": "A_KEY", "description": "first text"})
	h.api("POST", "/api/v1/requests", tok, map[string]string{"name": "B_KEY", "description": "first text"})
	a, _ := h.st.GetSecret("lab", "A_KEY")
	old := a.Ext.Proposal.Version()
	// The agent rewrites B's description after the admin loaded the page.
	h.api("POST", "/api/v1/requests", tok, map[string]string{"name": "B_KEY", "description": "changed text"})

	h.form("/requests/fill", url.Values{"namespace": {"lab"}, "name": {"A_KEY"}, "value.A_KEY": {"a-value"}, "proposal.A_KEY": {old}})
	h.form("/requests/fill", url.Values{"namespace": {"lab"}, "name": {"B_KEY"}, "value.B_KEY": {"b-value"}, "approvedesc": {"yes"}, "proposal.B_KEY": {old}})
	for _, n := range []string{"A_KEY", "B_KEY"} {
		sec, _ := h.st.GetSecret("lab", n)
		if sec.Pending || sec.Description != "" || sec.Ext == nil || sec.Ext.Proposal == nil {
			t.Fatalf("%s: %+v", n, sec)
		}
	}
	_, body := h.get("/inbox")
	if !strings.Contains(body, "description to approve") || !strings.Contains(body, "Approve description") {
		t.Fatal("waiting description lacks its inline buttons")
	}
	// Approving from the inbox lands back on the inbox.
	b, _ := h.st.GetSecret("lab", "B_KEY")
	resp := h.post("/secret/lab/B_KEY/proposal/approve", url.Values{"csrf": {h.csrf()}, "back": {"inbox"}, "version": {b.Ext.Proposal.Version()}, "description": {"changed text"}})
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || loc != "/inbox?msg=approved" {
		t.Fatalf("approve from inbox: %d %s", resp.StatusCode, loc)
	}
	if b, _ = h.st.GetSecret("lab", "B_KEY"); b.Description != "changed text" {
		t.Fatalf("not approved: %+v", b)
	}
}

// Every proposal that saving a card approves is shown on it: requests in
// a batch with the same description but different usage aren't merged.
func TestInboxShowsEveryProposalItApproves(t *testing.T) {
	h := newHarness(t)
	h.setup()
	tok := h.createToken("bot", "lab")
	h.api("POST", "/api/v1/requests/batch", tok, map[string]any{"namespace": "lab", "names": []string{"TWO_KEY", "TWO_SECRET"}, "description": "two api", "usage": "curl good"})
	h.api("POST", "/api/v1/requests", tok, map[string]string{"name": "TWO_SECRET", "description": "two api", "usage": "other usage text"})
	_, body := h.get("/inbox")
	for _, want := range []string{"curl good", "other usage text"} {
		if !strings.Contains(body, want) {
			t.Fatalf("card hides %q but would approve it", want)
		}
	}
	if strings.Count(body, "says it's for") != 2 {
		t.Fatal("expected both proposals shown")
	}
}

// A reject form that's stale or tampered with deletes nothing.
func TestInboxRejectBadForm(t *testing.T) {
	h := newHarness(t)
	h.setup()
	tok := h.createToken("bot", "lab")
	h.api("POST", "/api/v1/requests", tok, map[string]string{"name": "ONE_KEY"})
	for name, f := range map[string]url.Values{
		"no names":       {"namespace": {"lab"}},
		"bad namespace":  {"namespace": {"Lab/../x"}, "name": {"ONE_KEY"}},
		"bad name":       {"namespace": {"lab"}, "name": {"one key"}},
		"duplicate name": {"namespace": {"lab"}, "name": {"ONE_KEY", "ONE_KEY"}},
	} {
		if code, body := h.form("/requests/reject", f); code != http.StatusBadRequest || !strings.Contains(body, "out of date") {
			t.Fatalf("%s: %d", name, code)
		}
	}
	if sec, ok := h.st.GetSecret("lab", "ONE_KEY"); !ok || !sec.Pending {
		t.Fatal("a refused reject deleted the request")
	}
}
