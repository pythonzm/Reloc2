package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func newAuthedTestEnv(t *testing.T, token string) *testEnv {
	t.Helper()
	env := newTestEnv(t, false)
	statePath := filepath.Join(t.TempDir(), "reloc-state.json")
	store := newStateStore(statePath, t.Logf)
	srv, err := newServer(serverConfig{
		transparent: false,
		control:     true,
		uiToken:     token,
		dial:        env.dial,
		rootCAs:     env.pki.pool,
		logger:      discardLogger(),
	}, store)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.lanIP = "192.168.50.10"
	env.server = srv
	env.store = store
	env.statePath = statePath
	env.proxyAddr = startProxyServer(t, srv)
	return env
}

func noRedirectClient(t *testing.T, jar http.CookieJar, proxyAddr string) *http.Client {
	t.Helper()
	tr := &http.Transport{
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
		DisableCompression: true,
	}
	if proxyAddr != "" {
		u, err := url.Parse("http://" + proxyAddr)
		if err != nil {
			t.Fatalf("parse proxy url: %v", err)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Transport: tr,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestUIAuthDisabledByDefault(t *testing.T) {
	env := newTestEnv(t, false)
	ts := httptest.NewServer(env.server.uiHandler())
	defer ts.Close()

	client := noRedirectClient(t, nil, "")

	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}

	resp, err = client.Get(ts.URL + "/reloc-settings/save?action=query")
	if err != nil {
		t.Fatalf("GET query: %v", err)
	}
	d := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["error"] != "无已保存的坐标" {
		t.Fatalf("GET query = %d %v", resp.StatusCode, d)
	}

	resp, err = client.Get(ts.URL + "/auth/status")
	if err != nil {
		t.Fatalf("GET /auth/status: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if d["authEnabled"] != false || d["authenticated"] != true {
		t.Fatalf("/auth/status = %v, want authEnabled=false authenticated=true", d)
	}

	resp, err = client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("GET /login = %d Location=%q, want 302 /", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestUIAuthHandlerFlows(t *testing.T) {
	const secret = "s3cr3t-pass!"
	env := newAuthedTestEnv(t, secret)
	ts := httptest.NewServer(env.server.uiHandler())
	defer ts.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := noRedirectClient(t, jar, "")

	// /healthz stays public.
	resp, err := client.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "ok\n" {
		t.Fatalf("/healthz = %d %q", resp.StatusCode, string(b))
	}

	// /auth/status unauthenticated.
	resp, err = client.Get(ts.URL + "/auth/status")
	if err != nil {
		t.Fatalf("GET /auth/status: %v", err)
	}
	st := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || st["authEnabled"] != true || st["authenticated"] != false {
		t.Fatalf("/auth/status = %d %v", resp.StatusCode, st)
	}

	// / and /index.html redirect to /login.
	for _, p := range []string{"/", "/index.html"} {
		resp, err = client.Get(ts.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
			t.Fatalf("GET %s = %d Location=%q, want 302 /login", p, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// GET /login renders login page.
	resp, err = client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	loginBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(loginBody, []byte("Reloc(SSL By Pass) · 登录")) {
		t.Fatalf("GET /login = %d len=%d", resp.StatusCode, len(loginBody))
	}

	// OPTIONS preflight stays open without auth.
	optReq, _ := http.NewRequest(http.MethodOptions, ts.URL+"/reloc-settings/save", nil)
	resp, err = client.Do(optReq)
	if err != nil {
		t.Fatalf("OPTIONS settings: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("OPTIONS settings = %d ACAO=%q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
	}

	// API query without auth returns 401 JSON with WWW-Authenticate.
	resp, err = client.Get(ts.URL + "/reloc-settings/save?action=query")
	if err != nil {
		t.Fatalf("unauth GET settings: %v", err)
	}
	d := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized || d["success"] != false {
		t.Fatalf("unauth GET settings = %d %v", resp.StatusCode, d)
	}
	if !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer ") {
		t.Fatalf("WWW-Authenticate = %q, want Bearer", resp.Header.Get("WWW-Authenticate"))
	}

	// Wrong password via JSON returns 401 and sets no cookie.
	resp, err = client.Post(ts.URL+"/login", "application/json", strings.NewReader(`{"token":"wrong"}`))
	if err != nil {
		t.Fatalf("POST wrong JSON login: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized || d["success"] != false {
		t.Fatalf("wrong JSON login = %d %v", resp.StatusCode, d)
	}
	if findCookie(resp.Cookies(), sessionCookieName) != nil {
		t.Fatalf("wrong JSON login unexpectedly set session cookie")
	}

	// Wrong password via form returns 401 HTML with error and no cookie.
	resp, err = client.Post(ts.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader("token=wrong"))
	if err != nil {
		t.Fatalf("POST wrong form login: %v", err)
	}
	errHTML, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !bytes.Contains(errHTML, []byte("密码错误")) {
		t.Fatalf("wrong form login = %d body=%q", resp.StatusCode, string(errHTML))
	}
	if findCookie(resp.Cookies(), sessionCookieName) != nil {
		t.Fatalf("wrong form login unexpectedly set session cookie")
	}

	// Valid password via form returns 303 / and sets HttpOnly SameSite=Strict non-Secure cookie on HTTP.
	resp, err = client.Post(ts.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader("token="+url.QueryEscape(secret)))
	if err != nil {
		t.Fatalf("POST valid form login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("valid form login = %d Location=%q, want 303 /", resp.StatusCode, resp.Header.Get("Location"))
	}
	sc := findCookie(resp.Cookies(), sessionCookieName)
	if sc == nil || sc.Value == "" {
		t.Fatalf("valid form login missing session cookie")
	}
	if !sc.HttpOnly || sc.SameSite != http.SameSiteStrictMode || sc.Secure {
		t.Fatalf("unexpected HTTP cookie attributes: HttpOnly=%v SameSite=%v Secure=%v", sc.HttpOnly, sc.SameSite, sc.Secure)
	}

	// X-Forwarded-Proto: https sets Secure=true cookie.
	httpsReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(`{"token":"`+secret+`"}`))
	httpsReq.Header.Set("Content-Type", "application/json")
	httpsReq.Header.Set("Accept", "application/json")
	httpsReq.Header.Set("X-Forwarded-Proto", "https")
	httpsClient := noRedirectClient(t, nil, "")
	resp, err = httpsClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("POST https-forwarded JSON login: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("https-forwarded JSON login = %d %v", resp.StatusCode, d)
	}
	hsc := findCookie(resp.Cookies(), sessionCookieName)
	if hsc == nil || !hsc.Secure || !hsc.HttpOnly || hsc.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected HTTPS cookie attributes: %+v", hsc)
	}

	// Authenticated cookie accesses /, /login (302 /), /auth/status, and save/query/clear.
	resp, err = client.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("authed GET /: %v", err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(page, []byte("logoutBtn")) {
		t.Fatalf("authed GET / = %d len=%d", resp.StatusCode, len(page))
	}

	resp, err = client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatalf("authed GET /login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("authed GET /login = %d Location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp, err = client.Get(ts.URL + "/auth/status")
	if err != nil {
		t.Fatalf("authed GET /auth/status: %v", err)
	}
	st = decodeJSONBody(t, resp)
	if st["authEnabled"] != true || st["authenticated"] != true {
		t.Fatalf("authed /auth/status = %v", st)
	}

	resp, err = client.Get(ts.URL + "/reloc-settings/save?lon=114.1&lat=22.2&acc=15")
	if err != nil {
		t.Fatalf("authed save: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("authed save = %d %v", resp.StatusCode, d)
	}

	resp, err = client.Get(ts.URL + "/reloc-settings/save?action=query")
	if err != nil {
		t.Fatalf("authed query: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true || d["longitude"] != 114.1 {
		t.Fatalf("authed query = %d %v", resp.StatusCode, d)
	}

	resp, err = client.Get(ts.URL + "/reloc-settings/save?action=clear")
	if err != nil {
		t.Fatalf("authed clear: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("authed clear = %d %v", resp.StatusCode, d)
	}

	// Logout revokes session server-side and clears cookie.
	oldCookie := sc
	logoutReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/logout", nil)
	logoutReq.Header.Set("Accept", "application/json")
	resp, err = client.Do(logoutReq)
	if err != nil {
		t.Fatalf("POST /logout: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("POST /logout = %d %v", resp.StatusCode, d)
	}
	cleared := findCookie(resp.Cookies(), sessionCookieName)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("logout did not clear cookie: %+v", cleared)
	}

	// Replaying the revoked cookie must fail.
	replayClient := noRedirectClient(t, nil, "")
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req.AddCookie(oldCookie)
	resp, err = replayClient.Do(req)
	if err != nil {
		t.Fatalf("replay GET /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("replay GET / = %d, want 302 /login", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/reloc-settings/save?action=query", nil)
	req.AddCookie(oldCookie)
	resp, err = replayClient.Do(req)
	if err != nil {
		t.Fatalf("replay GET API: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replay GET API = %d, want 401", resp.StatusCode)
	}

	// Header token auth: Bearer and X-Reloc-Token valid & invalid.
	hdrCases := []struct {
		header, value string
		wantStatus    int
	}{
		{"Authorization", "Bearer " + secret, http.StatusOK},
		{"Authorization", "bearer " + secret, http.StatusOK},
		{"Authorization", "Bearer bad", http.StatusUnauthorized},
		{"X-Reloc-Token", secret, http.StatusOK},
		{"X-Reloc-Token", "bad", http.StatusUnauthorized},
	}
	for _, tc := range hdrCases {
		for _, path := range []string{"/reloc-settings/save?action=query", "/"} {
			r, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
			r.Header.Set(tc.header, tc.value)
			resp, err = replayClient.Do(r)
			if err != nil {
				t.Fatalf("%s %s: %v", tc.header, path, err)
			}
			resp.Body.Close()
			want := tc.wantStatus
			if path == "/" && tc.wantStatus == http.StatusUnauthorized {
				want = http.StatusFound
			}
			if resp.StatusCode != want {
				t.Fatalf("%s=%q GET %s status=%d, want %d", tc.header, tc.value, path, resp.StatusCode, want)
			}
		}
	}

	// Rate limit: >10 failures from the same IP returns 429.
	rlClient := noRedirectClient(t, nil, "")
	for i := 0; i < maxLoginFailures; i++ {
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(`{"token":"nope"}`))
		r.Header.Set("Content-Type", "application/json")
		resp, err = rlClient.Do(r)
		if err != nil {
			t.Fatalf("rl attempt %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("rl attempt %d status=%d, want 401", i, resp.StatusCode)
		}
	}
	r, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(`{"token":"`+secret+`"}`))
	r.Header.Set("Content-Type", "application/json")
	resp, err = rlClient.Do(r)
	if err != nil {
		t.Fatalf("rl blocked attempt: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rl blocked attempt status=%d, want 429", resp.StatusCode)
	}
}

func TestProxyPlainHTTPAuth(t *testing.T) {
	const secret = "proxy-secret"
	env := newAuthedTestEnv(t, secret)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := noRedirectClient(t, jar, env.proxyAddr)

	// Unauthenticated requests to http://reloc.setup/.
	resp, err := client.Get("http://reloc.setup/")
	if err != nil {
		t.Fatalf("GET reloc.setup/: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("GET reloc.setup/ = %d Location=%q, want 302 /login", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp, err = client.Get("http://reloc.setup/reloc-settings/save?action=query")
	if err != nil {
		t.Fatalf("GET reloc.setup settings: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET reloc.setup settings = %d, want 401", resp.StatusCode)
	}

	resp, err = client.Get("http://reloc.setup/healthz")
	if err != nil {
		t.Fatalf("GET reloc.setup/healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET reloc.setup/healthz = %d, want 200", resp.StatusCode)
	}

	// POST /login through proxy must be able to read request body and issue session cookie.
	resp, err = client.Post("http://reloc.setup/login", "application/json", strings.NewReader(`{"token":"`+secret+`"}`))
	if err != nil {
		t.Fatalf("POST reloc.setup/login: %v", err)
	}
	d := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("POST reloc.setup/login = %d %v", resp.StatusCode, d)
	}

	// Cookie grants access to page and save API.
	resp, err = client.Get("http://reloc.setup/")
	if err != nil {
		t.Fatalf("authed GET reloc.setup/: %v", err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(page, []byte("Reloc(SSL By Pass)")) {
		t.Fatalf("authed GET reloc.setup/ = %d len=%d", resp.StatusCode, len(page))
	}

	resp, err = client.Get("http://reloc.setup/reloc-settings/save?lon=113.6&lat=22.7&acc=20")
	if err != nil {
		t.Fatalf("authed GET reloc.setup save: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("authed GET reloc.setup save = %d %v", resp.StatusCode, d)
	}
	tgt, ok := env.store.Target()
	if !ok || tgt.Longitude != 113.6 || tgt.Latitude != 22.7 || tgt.Accuracy != 20 {
		t.Fatalf("stored target = %+v ok=%v", tgt, ok)
	}
}

func TestProxyMITMSettingsAuth(t *testing.T) {
	const secret = "mitm-secret"
	env := newAuthedTestEnv(t, secret)
	client := proxyClient(t, env.proxyAddr)

	// Unauthenticated MITM settings request returns 401 and does not hit origin.
	resp, err := client.Get("https://gs-loc.apple.com/reloc-settings/save?lon=114.25&lat=22.75&acc=30")
	if err != nil {
		t.Fatalf("unauth MITM save: %v", err)
	}
	d := decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized || d["success"] != false {
		t.Fatalf("unauth MITM save = %d %v", resp.StatusCode, d)
	}
	if env.recorder.contains("reloc-settings") {
		t.Fatalf("unauth MITM settings request must not reach origin")
	}
	if _, ok := env.store.Target(); ok {
		t.Fatalf("unauth MITM settings request must not save target")
	}

	// Keep-alive subsequent request with Bearer token succeeds.
	req, _ := http.NewRequest(http.MethodGet, "https://gs-loc.apple.com/reloc-settings/save?lon=114.25&lat=22.75&acc=30", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("Bearer MITM save: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true {
		t.Fatalf("Bearer MITM save = %d %v", resp.StatusCode, d)
	}

	// X-Reloc-Token query succeeds.
	req, _ = http.NewRequest(http.MethodGet, "https://gs-loc.apple.com/reloc-settings/save?action=query", nil)
	req.Header.Set("X-Reloc-Token", secret)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("X-Reloc-Token MITM query: %v", err)
	}
	d = decodeJSONBody(t, resp)
	if resp.StatusCode != http.StatusOK || d["success"] != true || d["longitude"] != 114.25 || d["latitude"] != 22.75 {
		t.Fatalf("X-Reloc-Token MITM query = %d %v", resp.StatusCode, d)
	}

	// Location rewrite (/clls/wloc) works without any auth header.
	wlocReq, _ := http.NewRequest(http.MethodPost, "https://gs-loc.apple.com/clls/wloc", strings.NewReader("body"))
	resp, err = client.Do(wlocReq)
	if err != nil {
		t.Fatalf("POST /clls/wloc: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /clls/wloc status = %d", resp.StatusCode)
	}
	wifiLocs, _ := decodeFrameLocations(t, body, 0)
	if len(wifiLocs) != 1 || !approx(wifiLocs[0][0], 22.75) || !approx(wifiLocs[0][1], 114.25) || int(wifiLocs[0][2]) != 30 {
		t.Fatalf("patched location = %v, want [22.75 114.25 30]", wifiLocs)
	}
}
