package auth

import (
	"encoding/base32"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(h, "correct horse battery") || CheckPassword(h, "wrong") {
		t.Fatal("password check wrong")
	}
}

// RFC 6238 appendix B test vector (SHA-1, seed "12345678901234567890").
func TestTOTPVector(t *testing.T) {
	seed := []byte("12345678901234567890")
	if got := totpCode(seed, 59/30); got != "287082" {
		t.Fatalf("got %s", got)
	}
	if _, ok := CheckTOTP(seed, "287082", time.Unix(59, 0)); !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := CheckTOTP(seed, "287082", time.Unix(59+120, 0)); ok {
		t.Fatal("stale code accepted")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter()
	now := time.Now()
	for i := 0; i < 5; i++ {
		if _, err := l.Try("a", false, now); err != nil {
			t.Fatal("locked too early")
		}
	}
	if _, err := l.Try("a", false, now); err == nil {
		t.Fatal("not locked after 5 failures")
	}
	if _, err := l.Try("b", false, now); err != nil {
		t.Fatal("other client locked")
	}
	if _, err := l.Try("a", false, now.Add(16*time.Minute)); err != nil {
		t.Fatal("lock didn't expire")
	}
}

// Attempts are reserved before checking, so parallel requests can't all
// pass the check before any failure is recorded.
func TestLimiterConcurrent(t *testing.T) {
	l := NewLimiter()
	now := time.Now()
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Try("a", false, now); err == nil {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 5 {
		t.Fatalf("%d parallel attempts allowed, want 5", allowed.Load())
	}
}

// Many addresses can exhaust the global limit, but a trusted client is
// limited only by its own failures, and success gives its attempt back.
func TestLimiterGlobalAndExempt(t *testing.T) {
	l := NewLimiter()
	now := time.Now()
	for i := 0; i < 20; i++ {
		if _, err := l.Try(fmt.Sprint("attacker-", i), false, now); err != nil {
			t.Fatalf("attempt %d locked", i)
		}
	}
	if _, err := l.Try("newcomer", false, now); err == nil {
		t.Fatal("global limit not applied")
	}
	a, err := l.Try("device:owner", true, now)
	if err != nil {
		t.Fatal("trusted client locked out by others' failures")
	}
	a.Succeed()
	for i := 0; i < 5; i++ {
		if _, err := l.Try("device:owner", true, now); err != nil {
			t.Fatalf("success didn't clear the trusted client's count (try %d)", i)
		}
	}
	if _, err := l.Try("device:owner", true, now); err == nil {
		t.Fatal("trusted client not limited by its own failures")
	}
}

// A stored hash that's damaged or in another format never matches: the
// login fails closed rather than erroring or accepting.
func TestCheckPasswordMalformed(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(h, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" || parts[1] != fmt.Sprint(pbkdf2Iterations) {
		t.Fatalf("hash format: %q", h)
	}
	join := func(p ...string) string { return strings.Join(p, "$") }
	for name, bad := range map[string]string{
		"empty":           "",
		"too few parts":   join(parts[0], parts[1], parts[2]),
		"too many parts":  h + "$x",
		"other algorithm": join("bcrypt", parts[1], parts[2], parts[3]),
		"iterations nan":  join(parts[0], "many", parts[2], parts[3]),
		"iterations zero": join(parts[0], "0", parts[2], parts[3]),
		"iterations neg":  join(parts[0], "-1", parts[2], parts[3]),
		"salt not base64": join(parts[0], parts[1], "!!!", parts[3]),
		"hash not base64": join(parts[0], parts[1], parts[2], "!!!"),
		"empty hash":      join(parts[0], parts[1], parts[2], ""),
		"other salt":      join(parts[0], parts[1], "AAAAAAAAAAAAAAAAAAAAAA", parts[3]),
		"other iteration": join(parts[0], "1000", parts[2], parts[3]),
	} {
		if CheckPassword(bad, "correct horse battery") {
			t.Errorf("%s: accepted", name)
		}
	}
	if CheckPassword(h, "") || CheckPassword(h, "correct horse battery ") {
		t.Fatal("near miss accepted")
	}
}

// Each hash gets its own salt, so equal passwords don't give equal hashes.
func TestHashPasswordSalted(t *testing.T) {
	a, _ := HashPassword("same password")
	b, _ := HashPassword("same password")
	if a == b || !CheckPassword(a, "same password") || !CheckPassword(b, "same password") {
		t.Fatal("hashes not salted, or don't verify")
	}
}

// RFC 6238 appendix B (SHA-1): the last six digits of each 8-digit code.
func TestTOTPVectors(t *testing.T) {
	seed := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := Code(seed, time.Unix(unix, 0)); got != want {
			t.Errorf("t=%d: got %s, want %s", unix, got, want)
		}
	}
}

// One step of drift either way is accepted and reported, so the caller
// can refuse a replay; two steps, other lengths and junk are not.
func TestCheckTOTPWindow(t *testing.T) {
	seed := NewTOTPSecret()
	now := time.Unix(1_800_000_015, 0)
	cur := now.Unix() / totpPeriod
	for _, d := range []int64{-1, 0, 1} {
		code := totpCode(seed, cur+d)
		if step, ok := CheckTOTP(seed, code, now); !ok || step != cur+d {
			t.Fatalf("drift %d: step %d ok %v", d, step, ok)
		}
		// As typed on a phone: spaced out, with a trailing newline.
		if _, ok := CheckTOTP(seed, " "+code[:3]+" "+code[3:]+"\n", now); !ok {
			t.Fatalf("drift %d: spaced code rejected", d)
		}
	}
	for _, d := range []int64{-2, 2} {
		if _, ok := CheckTOTP(seed, totpCode(seed, cur+d), now); ok {
			t.Fatalf("drift %d accepted", d)
		}
	}
	code := Code(seed, now)
	for _, bad := range []string{"", code[:5], code + "0", "abcdef", "0" + code} {
		if _, ok := CheckTOTP(seed, bad, now); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, ok := CheckTOTP(NewTOTPSecret(), code, now); ok {
		t.Fatal("another seed's code accepted")
	}
}

// The seed shown at setup, and the link the phone opens, give the same
// codes the server checks.
func TestTOTPSetupRoundTrip(t *testing.T) {
	seed := NewTOTPSecret()
	if len(seed) != 20 || string(seed) == string(NewTOTPSecret()) {
		t.Fatal("seed not 160 random bits")
	}
	enc := TOTPBase32(seed)
	if strings.Contains(enc, "=") {
		t.Fatalf("padded base32: %s", enc)
	}
	back, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enc)
	if err != nil || string(back) != string(seed) {
		t.Fatal("base32 seed doesn't decode back")
	}
	u, err := url.Parse(TOTPURI(seed, "keydrop", "admin@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/keydrop:admin@example.com" ||
		q.Get("secret") != enc || q.Get("issuer") != "keydrop" || q.Get("algorithm") != "SHA1" ||
		q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Fatalf("uri: %s", u)
	}
	if _, ok := CheckTOTP(back, Code(seed, time.Now()), time.Now()); !ok {
		t.Fatal("code from the shared seed rejected")
	}
}

// Succeed is idempotent, gives back only its own global slot, and an
// exempt attempt has none to give back.
func TestAttemptSucceed(t *testing.T) {
	l := &Limiter{PerClient: 5, Global: 3, Window: time.Minute, clients: map[string][]time.Time{}}
	now := time.Now()
	a, _ := l.Try("a", false, now)
	l.Try("b", false, now) // same instant: Succeed must remove one entry, not both
	a.Succeed()
	a.Succeed()
	if len(l.global) != 1 {
		t.Fatalf("global after succeed: %d, want 1", len(l.global))
	}
	if _, ok := l.clients["a"]; ok {
		t.Fatal("client's failures not cleared")
	}
	e, _ := l.Try("c", true, now)
	e.Succeed()
	if len(l.global) != 1 {
		t.Fatalf("exempt succeed changed the global count: %d", len(l.global))
	}
	// Failures that aged out don't count, and the global slots free up.
	l.Try("d", false, now)
	l.Try("e", false, now)
	if _, err := l.Try("f", false, now); err == nil {
		t.Fatal("global limit not applied")
	}
	if _, err := l.Try("f", false, now.Add(2*time.Minute)); err != nil {
		t.Fatal("aged-out failures still counted")
	}
}

// Past 10000 clients, idle ones are forgotten so the map can't grow
// without bound; recent ones are kept.
func TestLimiterForgetsIdleClients(t *testing.T) {
	l := NewLimiter()
	old := time.Now()
	for i := 0; i <= 10000; i++ {
		l.clients[fmt.Sprint("idle-", i)] = []time.Time{old}
	}
	now := old.Add(time.Hour)
	l.clients["recent"] = []time.Time{now}
	if _, err := l.Try("new", true, now); err != nil {
		t.Fatal(err)
	}
	if len(l.clients) != 2 {
		t.Fatalf("%d clients kept, want 2 (recent, new)", len(l.clients))
	}
}
