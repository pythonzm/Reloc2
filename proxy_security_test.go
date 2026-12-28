package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCertKeyPEM(t *testing.T, dir, prefix string, cert tls.Certificate) (string, string) {
	t.Helper()
	var certPEM []byte
	for _, der := range cert.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	certPath := filepath.Join(dir, prefix+".crt")
	keyPath := filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert pem: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key pem: %v", err)
	}
	return certPath, keyPath
}

func startHTTPSProxyServer(t *testing.T, srv *server, tlsCfg *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen https proxy: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleProxyTLSConn(c, tlsCfg)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func proxyClientWithURL(t *testing.T, proxyURL *url.URL) *http.Client {
	t.Helper()
	tr := &http.Transport{
		Proxy:              http.ProxyURL(proxyURL),
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
		DisableCompression: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

func newSecurityTestEnv(t *testing.T, proxyAuthSpec string, onlyReloc, transparent bool) (*testEnv, *bool) {
	t.Helper()
	base := newTestEnv(t, false)
	var sawProxyAuthHeader bool
	originMux := http.NewServeMux()
	originMux.HandleFunc("/clls/wloc", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			sawProxyAuthHeader = true
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(base.origFrame)
	})
	originAddr := startTLSServer(t, base.pki.issue(t, "gs-loc.apple.com", 101), originMux)
	dial := mappedDial(map[string]string{
		"gs-loc.apple.com:443":    originAddr,
		"gs-loc-cn.apple.com:443": originAddr,
		"example.test:443":        base.tunnelAddr,
	})

	statePath := filepath.Join(t.TempDir(), "state.json")
	store := newStateStore(statePath, t.Logf)
	if err := store.Save(113.95, 22.55, 20, nil); err != nil {
		t.Fatalf("save target: %v", err)
	}
	srv, err := newServer(serverConfig{
		transparent: transparent,
		control:     true,
		proxyAuth:   proxyAuthSpec,
		onlyReloc:   onlyReloc,
		dial:        dial,
		rootCAs:     base.pki.pool,
		logger:      discardLogger(),
	}, store)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.lanIP = "192.168.50.10"
	base.server = srv
	base.store = store
	base.dial = dial
	base.statePath = statePath
	if transparent {
		base.proxyAddr = startTransparentServer(t, srv)
	} else {
		base.proxyAddr = startProxyServer(t, srv)
	}
	return base, &sawProxyAuthHeader
}

func TestProxyAuthValidation(t *testing.T) {
	for _, bad := range []string{"nocolon", ":pass", "user:", ":"} {
		store := newStateStore(filepath.Join(t.TempDir(), "s.json"), t.Logf)
		if _, err := newServer(serverConfig{control: true, proxyAuth: bad, logger: discardLogger()}, store); err == nil {
			t.Fatalf("expected error for invalid proxyAuth %q", bad)
		}
	}
}

func TestProxyAuthAndOnlyReloc(t *testing.T) {
	env, sawProxyAuth := newSecurityTestEnv(t, "reloc:p@ss:123", true, false)

	// Unauthenticated CONNECT -> 407 Proxy-Authenticate: Basic.
	raw, err := net.Dial("tcp", env.proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = io.WriteString(raw, "CONNECT gs-loc.apple.com:443 HTTP/1.1\r\nHost: gs-loc.apple.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: http.MethodConnect})
	raw.Close()
	if err != nil {
		t.Fatalf("read 407 response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired || !strings.HasPrefix(resp.Header.Get("Proxy-Authenticate"), "Basic ") {
		t.Fatalf("unauth CONNECT = %d PA=%q, want 407 Basic", resp.StatusCode, resp.Header.Get("Proxy-Authenticate"))
	}

	// Wrong credentials -> 407.
	raw2, err := net.Dial("tcp", env.proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy 2: %v", err)
	}
	_, _ = io.WriteString(raw2, "GET http://reloc.setup/healthz HTTP/1.1\r\nHost: reloc.setup\r\nProxy-Authorization: Basic d3Jvbmc6d3Jvbmc=\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(raw2), &http.Request{Method: http.MethodGet})
	raw2.Close()
	if err != nil {
		t.Fatalf("read plain HTTP 407: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("wrong auth plain HTTP status = %d, want 407", resp2.StatusCode)
	}

	// Valid credentials (password contains ':') can MITM gs-loc.apple.com:443 and strip Proxy-Authorization.
	goodURL := &url.URL{Scheme: "http", User: url.UserPassword("reloc", "p@ss:123"), Host: env.proxyAddr}
	goodClient := proxyClientWithURL(t, goodURL)
	resp, err = goodClient.Post("https://gs-loc.apple.com/clls/wloc", "application/octet-stream", strings.NewReader("req"))
	if err != nil {
		t.Fatalf("authed POST /clls/wloc: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authed POST /clls/wloc status = %d", resp.StatusCode)
	}
	if *sawProxyAuth {
		t.Fatalf("Proxy-Authorization header leaked to origin")
	}
	wifiLocs, _ := decodeFrameLocations(t, body, 0)
	if len(wifiLocs) != 1 || !approx(wifiLocs[0][0], 22.55) || !approx(wifiLocs[0][1], 113.95) {
		t.Fatalf("patched location = %v, want [22.55 113.95]", wifiLocs)
	}

	// onlyReloc rejects non-reloc CONNECT, non-443 intercepted host CONNECT, and plain HTTP forwarding.
	for _, reqLine := range []string{
		"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n",
		"CONNECT gs-loc.apple.com:8443 HTTP/1.1\r\nHost: gs-loc.apple.com:8443\r\n",
		"GET http://example.test/hello HTTP/1.1\r\nHost: example.test\r\n",
	} {
		c, err := net.Dial("tcp", env.proxyAddr)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_, _ = io.WriteString(c, reqLine+"Proxy-Authorization: Basic cmVsb2M6cEBzczoxMjM=\r\n\r\n")
		r, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
		c.Close()
		if err != nil {
			t.Fatalf("read response for %q: %v", reqLine, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("%q status = %d, want 403", reqLine, r.StatusCode)
		}
	}
}

func TestTransparentOnlyReloc(t *testing.T) {
	env, _ := newSecurityTestEnv(t, "", true, true)

	// Intercepted SNI still works.
	raw, err := net.Dial("tcp", env.proxyAddr)
	if err != nil {
		t.Fatalf("dial transparent: %v", err)
	}
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "gs-loc.apple.com"})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("transparent intercepted handshake: %v", err)
	}
	tc.Close()

	// Non-intercepted SNI is closed when onlyReloc is true.
	raw2, err := net.Dial("tcp", env.proxyAddr)
	if err != nil {
		t.Fatalf("dial transparent 2: %v", err)
	}
	tc2 := tls.Client(raw2, &tls.Config{InsecureSkipVerify: true, ServerName: "example.test"})
	if err := tc2.Handshake(); err == nil {
		tc2.Close()
		t.Fatalf("expected non-reloc transparent SNI to be rejected")
	}
	tc2.Close()
}

func TestHTTPSProxyAndHTTPSUI(t *testing.T) {
	dir := t.TempDir()
	env, _ := newSecurityTestEnv(t, "reloc:tls-pass", true, false)

	certPath, keyPath := writeCertKeyPEM(t, dir, "proxy", env.pki.issue(t, "127.0.0.1", 500))
	proxyTLSCfg, err := newProxyTLSConfig(certPath, keyPath, t.Logf)
	if err != nil {
		t.Fatalf("newProxyTLSConfig: %v", err)
	}
	httpsProxyAddr := startHTTPSProxyServer(t, env.server, proxyTLSCfg)

	// Unauthenticated HTTPS proxy CONNECT returns 407.
	rawTLS, err := tls.Dial("tcp", httpsProxyAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial https proxy: %v", err)
	}
	_, _ = io.WriteString(rawTLS, "CONNECT gs-loc.apple.com:443 HTTP/1.1\r\nHost: gs-loc.apple.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(rawTLS), &http.Request{Method: http.MethodConnect})
	rawTLS.Close()
	if err != nil {
		t.Fatalf("read https proxy 407: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauth https proxy status = %d, want 407", resp.StatusCode)
	}

	// Authenticated HTTPS proxy rejects example.test (403) and performs nested TLS-in-TLS MITM for gs-loc.apple.com.
	client := proxyClientWithURL(t, &url.URL{Scheme: "https", User: url.UserPassword("reloc", "tls-pass"), Host: httpsProxyAddr})
	if _, err := client.Get("https://example.test/hello"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("expected Forbidden for example.test via HTTPS proxy, got %v", err)
	}
	resp, err = client.Post("https://gs-loc.apple.com/clls/wloc", "application/octet-stream", strings.NewReader("req"))
	if err != nil {
		t.Fatalf("nested TLS-in-TLS POST /clls/wloc: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("nested TLS-in-TLS status = %d", resp.StatusCode)
	}
	wifiLocs, _ := decodeFrameLocations(t, body, 0)
	if len(wifiLocs) != 1 || !approx(wifiLocs[0][0], 22.55) || !approx(wifiLocs[0][1], 113.95) {
		t.Fatalf("nested TLS-in-TLS patched location = %v", wifiLocs)
	}

	// HTTPS UI sets Secure session cookie automatically.
	uiStore := newStateStore(filepath.Join(dir, "ui.json"), t.Logf)
	uiSrvObj, err := newServer(serverConfig{control: true, uiToken: "ui-pass", logger: discardLogger()}, uiStore)
	if err != nil {
		t.Fatalf("newServer UI: %v", err)
	}
	uiTLSCfg, err := newUITLSConfig(certPath, keyPath, t.Logf)
	if err != nil {
		t.Fatalf("newUITLSConfig: %v", err)
	}
	uiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ui tls: %v", err)
	}
	httpSrv := &http.Server{Handler: uiSrvObj.uiHandler(), TLSConfig: uiTLSCfg}
	go func() { _ = httpSrv.ServeTLS(uiLn, "", "") }()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		_ = uiLn.Close()
	})
	uiClient := noRedirectClient(t, nil, "")
	resp, err = uiClient.Post("https://"+uiLn.Addr().String()+"/login", "application/json", strings.NewReader(`{"token":"ui-pass"}`))
	if err != nil {
		t.Fatalf("HTTPS UI login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS UI login status = %d", resp.StatusCode)
	}
	sc := findCookie(resp.Cookies(), sessionCookieName)
	if sc == nil || !sc.Secure || !sc.HttpOnly {
		t.Fatalf("HTTPS UI cookie missing Secure/HttpOnly: %+v", sc)
	}
}

func TestCertReloader(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	cert1 := pki.issue(t, "first.example", 1)
	certPath, keyPath := writeCertKeyPEM(t, dir, "reload", cert1)

	now := time.Now()
	cr, err := newCertReloader(certPath, keyPath, t.Logf)
	if err != nil {
		t.Fatalf("newCertReloader: %v", err)
	}
	cr.interval = 10 * time.Second
	cr.now = func() time.Time { return now }

	got, err := cr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("initial GetCertificate: %v", err)
	}
	parsed, _ := x509.ParseCertificate(got.Certificate[0])
	if parsed.Subject.CommonName != "first.example" {
		t.Fatalf("initial CN = %q, want first.example", parsed.Subject.CommonName)
	}

	// Replace with second certificate and advance clock + mtime.
	cert2 := pki.issue(t, "second.example", 2)
	writeCertKeyPEM(t, dir, "reload", cert2)
	future := now.Add(time.Minute)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)
	now = future

	got, err = cr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("reloaded GetCertificate: %v", err)
	}
	parsed, _ = x509.ParseCertificate(got.Certificate[0])
	if parsed.Subject.CommonName != "second.example" {
		t.Fatalf("reloaded CN = %q, want second.example", parsed.Subject.CommonName)
	}

	// Corrupt files and verify reloader keeps serving the last valid certificate.
	_ = os.WriteFile(certPath, []byte("not-a-pem"), 0o600)
	later := future.Add(time.Minute)
	_ = os.Chtimes(certPath, later, later)
	now = later

	got, err = cr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("fallback GetCertificate: %v", err)
	}
	parsed, _ = x509.ParseCertificate(got.Certificate[0])
	if parsed.Subject.CommonName != "second.example" {
		t.Fatalf("fallback CN = %q, want second.example", parsed.Subject.CommonName)
	}
}
