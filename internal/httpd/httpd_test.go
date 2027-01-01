package httpd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/elexation/dockwatch/internal/auth"
	"github.com/elexation/dockwatch/internal/inventory"
	"github.com/elexation/dockwatch/internal/store"
	"github.com/elexation/dockwatch/internal/web"
)

type fakeReader struct{ inv inventory.Inventory }

func (f fakeReader) Read(context.Context) (inventory.Inventory, error) { return f.inv, nil }

func newTestServer(t *testing.T, secure bool) (*Server, *store.Store) {
	return newTestServerWith(t, secure, nil)
}

// newTestServerWith lets a test adjust the Config before New.
func newTestServerWith(t *testing.T, secure bool, mod func(*Config)) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	r, err := web.NewRenderer()
	if err != nil {
		t.Fatalf("web.NewRenderer: %v", err)
	}
	sfs, err := web.StaticFS()
	if err != nil {
		t.Fatalf("web.StaticFS: %v", err)
	}
	inv := inventory.Inventory{V: 1, Host: "local", Docker: inventory.DockerOK, Containers: []inventory.Container{}}
	cfg := Config{
		Renderer:         r,
		Store:            st,
		Local:            fakeReader{inv: inv},
		StaticFS:         sfs,
		LocalName:        "local",
		NotificationsOff: true,
		SecureCookie:     secure,
	}
	if mod != nil {
		mod(&cfg)
	}
	return New(cfg), st
}

// loginSession seeds the admin and returns a valid session cookie.
func loginSession(t *testing.T, s *Server, st *store.Store) *http.Cookie {
	t.Helper()
	seedAdmin(t, st, "admin", "hunter2pass")
	c := sessionCookieOf(do(s, "POST", "/login", url.Values{"username": {"admin"}, "password": {"hunter2pass"}}))
	if c == nil {
		t.Fatal("no session cookie after login")
	}
	return c
}

func seedAdmin(t *testing.T, st *store.Store, user, pw string) {
	t.Helper()
	h, err := auth.Hash(pw)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := st.CreateAdmin(store.Admin{Username: user, Hash: h, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
}

func do(s *Server, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func sessionCookieOf(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	return nil
}

func wantRedirect(t *testing.T, rec *httptest.ResponseRecorder, to string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != to {
		t.Fatalf("code=%d loc=%q, want 303 -> %s", rec.Code, rec.Header().Get("Location"), to)
	}
}

func TestFreshInstallRoutesToSetup(t *testing.T) {
	s, _ := newTestServer(t, false)
	wantRedirect(t, do(s, "GET", "/", nil), "/setup")

	rec := do(s, "GET", "/setup", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /setup: code=%d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Create account") {
		t.Error("setup page missing 'Create account'")
	}
}

func TestSetupCreatesAdminThenLocks(t *testing.T) {
	s, st := newTestServer(t, false)

	form := url.Values{"username": {"admin"}, "password": {"hunter2pass"}, "confirm": {"hunter2pass"}}
	rec := do(s, "POST", "/setup", form)
	wantRedirect(t, rec, "/")
	cookie := sessionCookieOf(rec)
	if cookie == nil || cookie.Value == "" {
		t.Fatal("POST /setup did not set a session cookie")
	}
	if exists, _ := st.AdminExists(); !exists {
		t.Fatal("admin not created")
	}
	// Self-destructed: GET /setup now redirects to /login.
	wantRedirect(t, do(s, "GET", "/setup", nil), "/login")
	// The fresh session reaches the dashboard.
	if rec := do(s, "GET", "/", nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("GET / with session: code=%d, want 200", rec.Code)
	}
}

func TestSetupFailsClosedOnStoreError(t *testing.T) {
	s, st := newTestServer(t, false)
	st.Close() // every store read now errors
	wantRedirect(t, do(s, "GET", "/setup", nil), "/login")
	form := url.Values{"username": {"admin"}, "password": {"hunter2pass"}, "confirm": {"hunter2pass"}}
	wantRedirect(t, do(s, "POST", "/setup", form), "/login")
}

func TestSetupRejectsMismatch(t *testing.T) {
	s, st := newTestServer(t, false)
	form := url.Values{"username": {"admin"}, "password": {"hunter2pass"}, "confirm": {"different1"}}
	rec := do(s, "POST", "/setup", form)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /setup mismatch: code=%d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Passwords don&#39;t match.") {
		t.Error("missing mismatch error")
	}
	if exists, _ := st.AdminExists(); exists {
		t.Error("admin created despite validation failure")
	}
}

func TestSetupRejectsShortPassword(t *testing.T) {
	s, _ := newTestServer(t, false)
	form := url.Values{"username": {"admin"}, "password": {"short"}, "confirm": {"short"}}
	rec := do(s, "POST", "/setup", form)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code=%d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "at least 8 characters") {
		t.Error("missing short-password error")
	}
}

func TestLoginFlow(t *testing.T) {
	s, st := newTestServer(t, false)
	seedAdmin(t, st, "admin", "hunter2pass")

	if rec := do(s, "GET", "/login", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Sign in") {
		t.Fatalf("GET /login: code=%d", rec.Code)
	}

	rec := do(s, "POST", "/login", url.Values{"username": {"admin"}, "password": {"wrongpass1"}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad login: code=%d, want 401", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Incorrect username or password") {
		t.Error("missing login banner")
	}
	if c := sessionCookieOf(rec); c != nil && c.Value != "" {
		t.Error("bad login set a session cookie")
	}

	rec = do(s, "POST", "/login", url.Values{"username": {"admin"}, "password": {"hunter2pass"}})
	wantRedirect(t, rec, "/")
	if c := sessionCookieOf(rec); c == nil || c.Value == "" {
		t.Fatal("good login set no session cookie")
	}
}

func TestGateRedirectsUnauthenticated(t *testing.T) {
	s, st := newTestServer(t, false)
	seedAdmin(t, st, "admin", "hunter2pass")
	for _, path := range []string{"/", "/settings"} {
		wantRedirect(t, do(s, "GET", path, nil), "/login")
	}
}

func TestLogout(t *testing.T) {
	s, st := newTestServer(t, false)
	seedAdmin(t, st, "admin", "hunter2pass")
	cookie := sessionCookieOf(do(s, "POST", "/login", url.Values{"username": {"admin"}, "password": {"hunter2pass"}}))
	if cookie == nil {
		t.Fatal("no session after login")
	}

	wantRedirect(t, do(s, "POST", "/logout", nil, cookie), "/login")
	if _, found, _ := st.GetSession(cookie.Value); found {
		t.Error("session not deleted on logout")
	}
	wantRedirect(t, do(s, "GET", "/", nil, cookie), "/login")
}

func TestResetAdminInvalidatesSessions(t *testing.T) {
	s, st := newTestServer(t, false)
	seedAdmin(t, st, "admin", "hunter2pass")
	cookie := sessionCookieOf(do(s, "POST", "/login", url.Values{"username": {"admin"}, "password": {"hunter2pass"}}))
	if cookie == nil {
		t.Fatal("no session after login")
	}

	// Simulate the DW_RESET_ADMIN startup path.
	if err := st.DeleteAdmin(); err != nil {
		t.Fatal(err)
	}
	if err := st.ClearSessions(); err != nil {
		t.Fatal(err)
	}

	if _, found, _ := st.GetSession(cookie.Value); found {
		t.Error("session survived reset")
	}
	// Admin wiped: the old cookie is rejected and setup is re-armed.
	wantRedirect(t, do(s, "GET", "/", nil, cookie), "/setup")
}

func TestPasswordRequiresSession(t *testing.T) {
	s, st := newTestServer(t, false)
	seedAdmin(t, st, "admin", "hunter2pass")
	wantRedirect(t, do(s, "GET", "/settings", nil), "/login")
	form := url.Values{"current": {"hunter2pass"}, "password": {"replacement1"}, "confirm": {"replacement1"}}
	wantRedirect(t, do(s, "POST", "/settings/password", form), "/login")

	// The unauthenticated POST must not have changed anything.
	admin, _, err := st.GetAdmin()
	if err != nil {
		t.Fatal(err)
	}
	if match, _ := auth.Verify(admin.Hash, "hunter2pass"); !match {
		t.Error("password changed without a session")
	}
}

func TestPasswordChangeRotatesHashAndSessions(t *testing.T) {
	s, st := newTestServer(t, false)
	cookie := loginSession(t, s, st)
	// A second sign-in stands in for a session on another device.
	other := sessionCookieOf(do(s, "POST", "/login", url.Values{"username": {"admin"}, "password": {"hunter2pass"}}))
	if other == nil {
		t.Fatal("no second session")
	}

	form := url.Values{"current": {"hunter2pass"}, "password": {"replacement1"}, "confirm": {"replacement1"}}
	rec := do(s, "POST", "/settings/password", form, cookie)
	wantRedirect(t, rec, "/settings?changed=1")

	admin, _, err := st.GetAdmin()
	if err != nil {
		t.Fatal(err)
	}
	if match, _ := auth.Verify(admin.Hash, "replacement1"); !match {
		t.Error("new password does not verify")
	}
	if match, _ := auth.Verify(admin.Hash, "hunter2pass"); match {
		t.Error("old password still verifies")
	}

	// The other device is evicted; this one is carried over to a fresh cookie.
	if _, found, _ := st.GetSession(other.Value); found {
		t.Error("other session survived the change")
	}
	reissued := sessionCookieOf(rec)
	if reissued == nil || reissued.Value == "" {
		t.Fatal("no reissued session cookie")
	}
	if reissued.Value == cookie.Value {
		t.Error("session id was reused rather than reissued")
	}
	page := do(s, "GET", "/settings?changed=1", nil, reissued)
	if page.Code != http.StatusOK {
		t.Fatalf("reissued session rejected: code=%d", page.Code)
	}
	if !strings.Contains(page.Body.String(), "Password changed") {
		t.Error("no confirmation after the redirect")
	}
}

func TestPasswordChangeEvictsRacingSession(t *testing.T) {
	s, st := newTestServer(t, false)
	cookie := loginSession(t, s, st)
	stale, _, err := st.GetAdmin()
	if err != nil {
		t.Fatal(err)
	}

	form := url.Values{"current": {"hunter2pass"}, "password": {"replacement1"}, "confirm": {"replacement1"}}
	wantRedirect(t, do(s, "POST", "/settings/password", form, cookie), "/settings?changed=1")

	// A login that verified the old hash before the change, then wrote its
	// session after the wipe.
	racer := store.Session{ID: "racer", Username: "admin", Expiry: time.Now().Add(time.Hour), Epoch: stale.Epoch}
	if err := st.PutSession(racer); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, do(s, "GET", "/", nil, &http.Cookie{Name: sessionCookie, Value: racer.ID}), "/login")
	if _, found, _ := st.GetSession(racer.ID); found {
		t.Error("stale-epoch session was not evicted")
	}
}

func TestPasswordChangeRejects(t *testing.T) {
	// want is matched against the served HTML, so apostrophes arrive escaped.
	for _, tc := range []struct {
		name string
		form url.Values
		err  string
		want string
	}{
		{
			"wrong current",
			url.Values{"current": {"wrongpass1"}, "password": {"replacement1"}, "confirm": {"replacement1"}},
			"current", "Current password is incorrect",
		},
		{
			"too short",
			url.Values{"current": {"hunter2pass"}, "password": {"short1"}, "confirm": {"short1"}},
			"short", passwordTooShort,
		},
		{
			"too short in characters",
			url.Values{"current": {"hunter2pass"}, "password": {"ééééé"}, "confirm": {"ééééé"}},
			"short", passwordTooShort,
		},
		{
			"mismatched confirm",
			url.Values{"current": {"hunter2pass"}, "password": {"replacement1"}, "confirm": {"replacement2"}},
			"mismatch", "Passwords don&#39;t match.",
		},
		{
			"unchanged",
			url.Values{"current": {"hunter2pass"}, "password": {"hunter2pass"}, "confirm": {"hunter2pass"}},
			"same", "must differ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, st := newTestServer(t, false)
			cookie := loginSession(t, s, st)

			// A redirect, never a rendered POST response, so a reload cannot resubmit.
			to := "/settings?err=" + tc.err
			wantRedirect(t, do(s, "POST", "/settings/password", tc.form, cookie), to)
			if page := do(s, "GET", to, nil, cookie); !strings.Contains(page.Body.String(), tc.want) {
				t.Errorf("page missing %q", tc.want)
			}
			// Every rejection must leave the stored password untouched.
			admin, _, err := st.GetAdmin()
			if err != nil {
				t.Fatal(err)
			}
			if match, _ := auth.Verify(admin.Hash, "hunter2pass"); !match {
				t.Error("password changed despite rejection")
			}
			if _, found, _ := st.GetSession(cookie.Value); !found {
				t.Error("session dropped on a rejected change")
			}
		})
	}
}

func TestLoginThrottlesRepeatedFailures(t *testing.T) {
	now := time.Now()
	s, st := newTestServerWith(t, false, func(c *Config) { c.Now = func() time.Time { return now } })
	seedAdmin(t, st, "admin", "hunter2pass")
	wrong := url.Values{"username": {"admin"}, "password": {"wrongpass1"}}
	right := url.Values{"username": {"admin"}, "password": {"hunter2pass"}}

	for i := 0; i <= freeFailures; i++ {
		if rec := do(s, "POST", "/login", wrong); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong attempt %d: code=%d, want 401", i+1, rec.Code)
		}
	}
	// Blocked now, so even the right password is refused unchecked.
	rec := do(s, "POST", "/login", right)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("during block: code=%d retry-after=%q, want 429 and 1", rec.Code, rec.Header().Get("Retry-After"))
	}
	if c := sessionCookieOf(rec); c != nil && c.Value != "" {
		t.Error("blocked attempt set a session cookie")
	}

	now = now.Add(2 * time.Second)
	wantRedirect(t, do(s, "POST", "/login", right), "/")
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	s, _ := newTestServer(t, false)
	for _, path := range []string{"/", "/setup", "/static/app.js", "/missing"} {
		h := do(s, "GET", path, nil).Header()
		if h.Get("Content-Security-Policy") != contentPolicy || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s: headers = %v, want the policy and nosniff", path, h)
		}
	}
}

func TestHSTSOnlyBehindProxy(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		s, _ := newTestServerWith(t, true, func(c *Config) { c.TrustedProxy = trusted })
		if got := do(s, "GET", "/setup", nil).Header().Get("Strict-Transport-Security"); (got != "") != trusted {
			t.Errorf("trusted proxy %v: Strict-Transport-Security = %q", trusted, got)
		}
	}
}

func TestClientAddr(t *testing.T) {
	for _, tc := range []struct {
		name    string
		trusted bool
		fwd     []string
		want    string
	}{
		{"direct", false, nil, "192.0.2.1"},
		{"untrusted header ignored", false, []string{"198.51.100.7"}, "192.0.2.1"},
		{"proxy without header", true, nil, "192.0.2.1"},
		{"forged entry skipped", true, []string{"203.0.113.9, 198.51.100.7"}, "198.51.100.7"},
		{"forged line skipped", true, []string{"203.0.113.9", "198.51.100.7"}, "198.51.100.7"},
	} {
		s := &Server{cfg: Config{TrustedProxy: tc.trusted}}
		req := httptest.NewRequest("POST", "/login", nil) // RemoteAddr 192.0.2.1:1234
		for _, v := range tc.fwd {
			req.Header.Add("X-Forwarded-For", v)
		}
		if got := s.clientAddr(req); got != tc.want {
			t.Errorf("%s: clientAddr = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestCrossOriginPostRejected(t *testing.T) {
	s, _ := newTestServer(t, false)
	for site, want := range map[string]int{
		"cross-site":  http.StatusForbidden,
		"same-site":   http.StatusForbidden, // a sibling subdomain, which SameSite lets through
		"same-origin": http.StatusSeeOther,
	} {
		req := httptest.NewRequest("POST", "/logout", nil)
		req.Header.Set("Sec-Fetch-Site", site)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("Sec-Fetch-Site %s: code=%d, want %d", site, rec.Code, want)
		}
	}
}

func TestOversizedFormRejected(t *testing.T) {
	s, st := newTestServer(t, false)
	seedAdmin(t, st, "admin", "hunter2pass")
	// Valid credentials, so only the size cap can turn this away.
	form := url.Values{"username": {"admin"}, "password": {"hunter2pass"}, "pad": {strings.Repeat("x", maxBodyBytes)}}
	if rec := do(s, "POST", "/login", form); rec.Code != http.StatusUnauthorized {
		t.Fatalf("oversized login: code=%d, want 401", rec.Code)
	}
}

func TestCookieFlags(t *testing.T) {
	for _, tc := range []struct {
		name   string
		secure bool
	}{
		{"plain-or-proxied", false},
		{"https-or-trusted-proxy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, st := newTestServer(t, tc.secure)
			seedAdmin(t, st, "admin", "hunter2pass")
			c := sessionCookieOf(do(s, "POST", "/login", url.Values{"username": {"admin"}, "password": {"hunter2pass"}}))
			if c == nil {
				t.Fatal("no session cookie")
			}
			if !c.HttpOnly {
				t.Error("cookie not HttpOnly")
			}
			if c.SameSite != http.SameSiteStrictMode {
				t.Errorf("SameSite = %v, want Strict", c.SameSite)
			}
			if c.Secure != tc.secure {
				t.Errorf("Secure = %v, want %v", c.Secure, tc.secure)
			}
		})
	}
}

func TestStaticServed(t *testing.T) {
	s, _ := newTestServer(t, false)
	if rec := do(s, "GET", "/static/dw-harbor.css", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /static/dw-harbor.css: code=%d, want 200", rec.Code)
	}
}

func TestCheckNowTriggersScheduler(t *testing.T) {
	calls := 0
	s, st := newTestServerWith(t, false, func(c *Config) {
		c.Trigger = func() { calls++ }
	})
	seedAdmin(t, st, "admin", "hunter2pass")

	wantRedirect(t, do(s, "POST", "/check", nil), "/login")
	if calls != 0 {
		t.Fatal("unauthenticated POST /check reached the trigger")
	}

	cookie := sessionCookieOf(do(s, "POST", "/login", url.Values{"username": {"admin"}, "password": {"hunter2pass"}}))
	rec := do(s, "POST", "/check", nil, cookie)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /check: code=%d, want 202", rec.Code)
	}
	if calls != 1 {
		t.Errorf("trigger called %d times, want 1", calls)
	}
}

func TestCheckNowUnavailableWithoutScheduler(t *testing.T) {
	s, st := newTestServer(t, false)
	cookie := loginSession(t, s, st)
	if rec := do(s, "POST", "/check", nil, cookie); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /check without a trigger: code=%d, want 503", rec.Code)
	}
}

func TestCheckStatus(t *testing.T) {
	done := time.Date(2026, 7, 13, 10, 0, 0, 0, time.UTC)
	s, st := newTestServerWith(t, false, func(c *Config) {
		c.CheckRunning = func() bool { return true }
		c.LastCycleDone = func() time.Time { return done }
	})
	cookie := loginSession(t, s, st)

	rec := do(s, "GET", "/check", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /check: code=%d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var got struct {
		Running   bool   `json:"running"`
		LastCycle string `json:"lastCycle"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !got.Running || got.LastCycle != done.Format(time.RFC3339Nano) {
		t.Errorf("status = %+v, want running with lastCycle %s", got, done.Format(time.RFC3339Nano))
	}
}

func TestCheckStatusZeroBeforeFirstCycle(t *testing.T) {
	s, st := newTestServer(t, false)
	cookie := loginSession(t, s, st)
	var got struct {
		Running   bool   `json:"running"`
		LastCycle string `json:"lastCycle"`
	}
	rec := do(s, "GET", "/check", nil, cookie)
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if got.Running || got.LastCycle != "" {
		t.Errorf("status = %+v, want idle with empty lastCycle", got)
	}
}

func TestDashboardIncludesAgentRows(t *testing.T) {
	agentInv := inventory.Inventory{
		V: 1, Host: "pi4", Docker: inventory.DockerOK,
		Containers: []inventory.Container{
			{Name: "gitea-remote", Image: "gitea/gitea:1.24.3", State: "running", RepoDigests: []string{"gitea/gitea@sha256:aaa"}},
		},
	}
	s, st := newTestServerWith(t, false, func(c *Config) {
		c.AgentInventories = func() []inventory.Inventory { return []inventory.Inventory{agentInv} }
	})
	cookie := loginSession(t, s, st)

	rec := do(s, "GET", "/", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: code=%d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"gitea-remote", "pi4"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard missing agent data %q", want)
		}
	}
}

func TestDashboardMarksUnreachableAgentStale(t *testing.T) {
	agentInv := inventory.Inventory{
		V: 1, Host: "pi4", Docker: inventory.DockerOK,
		Containers: []inventory.Container{
			{Name: "gitea-remote", Image: "gitea/gitea:1.24.3", State: "running", RepoDigests: []string{"gitea/gitea@sha256:aaa"}},
		},
	}
	s, st := newTestServerWith(t, false, func(c *Config) {
		c.AgentInventories = func() []inventory.Inventory { return []inventory.Inventory{agentInv} }
	})
	// The poller keeps serving the last-known inventory of a down agent, so the
	// rows survive the failed poll and must say so.
	if err := st.PutAgent(store.AgentStatus{
		Name: "pi4", LastOK: false, LastPoll: time.Now(),
		LastSuccess: time.Now().Add(-3 * time.Hour), ConsecutiveFailures: 4,
	}); err != nil {
		t.Fatal(err)
	}
	cookie := loginSession(t, s, st)

	rec := do(s, "GET", "/", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: code=%d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"gitea-remote", "unreachable", "last seen 3h ago", `class="dw-row stale"`} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard missing %q for the unreachable agent", want)
		}
	}
}

func TestSettingsAgentsDockerUnavailable(t *testing.T) {
	s, st := newTestServerWith(t, false, func(c *Config) {
		c.AgentInventories = func() []inventory.Inventory {
			return []inventory.Inventory{{V: 1, Host: "pi4", Docker: inventory.DockerUnavailable}}
		}
	})
	if err := st.PutAgent(store.AgentStatus{Name: "pi4", LastOK: true, LastPoll: time.Now(), LastSuccess: time.Now()}); err != nil {
		t.Fatal(err)
	}
	cookie := loginSession(t, s, st)

	rec := do(s, "GET", "/settings", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /settings: code=%d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Docker unavailable", "local runs the hub itself"} {
		if !strings.Contains(body, want) {
			t.Errorf("settings agents section missing %q", want)
		}
	}
	// The agents page moved into Settings, with no redirect left behind.
	if rec := do(s, "GET", "/agents", nil, cookie); rec.Code != http.StatusNotFound {
		t.Errorf("GET /agents: code=%d, want 404", rec.Code)
	}
}

func TestDashboardNoticesAgentFlag(t *testing.T) {
	s, st := newTestServer(t, false)
	if err := st.PutAgent(store.AgentStatus{
		Name: "pi4", LastOK: true, LastPoll: time.Now(), LastSuccess: time.Now(),
		BundleStaged: true,
	}); err != nil {
		t.Fatal(err)
	}
	cookie := loginSession(t, s, st)

	rec := do(s, "GET", "/", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: code=%d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<b>Agent pi4.</b> Renewed bundle not yet installed.") {
		t.Error("dashboard missing the renewed-bundle notice for pi4")
	}
}
