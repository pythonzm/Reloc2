package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "reloc_session"
	sessionTTL        = 7 * 24 * time.Hour
	maxSessions       = 256
	loginFailWindow   = time.Minute
	maxLoginFailures  = 10
	maxFailureIPs     = 1024
	authErrorMarker   = "<!--AUTH_ERROR-->"
)

type sessionEntry struct {
	createdAt time.Time
	expiresAt time.Time
}

type uiAuth struct {
	tokenHash [32]byte
	enabled   bool

	mu       sync.Mutex
	sessions map[string]sessionEntry
	failures map[string][]time.Time
	now      func() time.Time
}

func newUIAuth(token string) *uiAuth {
	if token == "" {
		return &uiAuth{now: time.Now}
	}
	return &uiAuth{
		tokenHash: sha256.Sum256([]byte(token)),
		enabled:   true,
		sessions:  make(map[string]sessionEntry),
		failures:  make(map[string][]time.Time),
		now:       time.Now,
	}
}

func (a *uiAuth) Enabled() bool {
	return a != nil && a.enabled
}

func (a *uiAuth) currentTime() time.Time {
	if a != nil && a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a *uiAuth) verifyToken(candidate string) bool {
	if !a.Enabled() || candidate == "" {
		return false
	}
	sum := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(a.tokenHash[:], sum[:]) == 1
}

func (a *uiAuth) isAuthenticated(r *http.Request) bool {
	if !a.Enabled() {
		return true
	}
	if authz := r.Header.Get("Authorization"); len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		if a.verifyToken(strings.TrimSpace(authz[7:])) {
			return true
		}
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Reloc-Token")); tok != "" {
		if a.verifyToken(tok) {
			return true
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		now := a.currentTime()
		a.mu.Lock()
		entry, ok := a.sessions[c.Value]
		if ok && now.Before(entry.expiresAt) {
			a.mu.Unlock()
			return true
		}
		if ok {
			delete(a.sessions, c.Value)
		}
		a.mu.Unlock()
	}
	return false
}

func (a *uiAuth) createSession() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	sid := hex.EncodeToString(raw[:])
	now := a.currentTime()

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sessions == nil {
		a.sessions = make(map[string]sessionEntry)
	}
	for id, e := range a.sessions {
		if !now.Before(e.expiresAt) {
			delete(a.sessions, id)
		}
	}
	if len(a.sessions) >= maxSessions {
		var oldestID string
		var oldestTime time.Time
		first := true
		for id, e := range a.sessions {
			if first || e.createdAt.Before(oldestTime) {
				oldestID = id
				oldestTime = e.createdAt
				first = false
			}
		}
		if !first {
			delete(a.sessions, oldestID)
		}
	}
	a.sessions[sid] = sessionEntry{
		createdAt: now,
		expiresAt: now.Add(sessionTTL),
	}
	return sid, nil
}

func (a *uiAuth) revokeSession(id string) {
	if a == nil || id == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, id)
	a.mu.Unlock()
}

func pruneFailureTimes(times []time.Time, cutoff time.Time) []time.Time {
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	return kept
}

func (a *uiAuth) checkRateLimit(ip string) bool {
	if !a.Enabled() {
		return true
	}
	cutoff := a.currentTime().Add(-loginFailWindow)
	a.mu.Lock()
	defer a.mu.Unlock()
	recent := pruneFailureTimes(a.failures[ip], cutoff)
	if len(recent) == 0 {
		delete(a.failures, ip)
		return true
	}
	a.failures[ip] = recent
	return len(recent) < maxLoginFailures
}

func (a *uiAuth) recordFailure(ip string) {
	if !a.Enabled() {
		return
	}
	now := a.currentTime()
	cutoff := now.Add(-loginFailWindow)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failures == nil {
		a.failures = make(map[string][]time.Time)
	}
	for k, ts := range a.failures {
		kept := pruneFailureTimes(ts, cutoff)
		if len(kept) == 0 {
			delete(a.failures, k)
		} else {
			a.failures[k] = kept
		}
	}
	if _, exists := a.failures[ip]; !exists && len(a.failures) >= maxFailureIPs {
		var oldestIP string
		var oldestLatest time.Time
		first := true
		for k, ts := range a.failures {
			latest := ts[len(ts)-1]
			if first || latest.Before(oldestLatest) {
				oldestIP = k
				oldestLatest = latest
				first = false
			}
		}
		if !first {
			delete(a.failures, oldestIP)
		}
	}
	a.failures[ip] = append(a.failures[ip], now)
}

func (a *uiAuth) clearFailures(ip string) {
	if !a.Enabled() {
		return
	}
	a.mu.Lock()
	delete(a.failures, ip)
	a.mu.Unlock()
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func (a *uiAuth) setSessionCookie(w http.ResponseWriter, r *http.Request, sid string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPSRequest(r),
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (a *uiAuth) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPSRequest(r),
		MaxAge:   -1,
	})
}

func clientWantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json") ||
		strings.Contains(r.Header.Get("Content-Type"), "application/json")
}

func writeJSONResponse(w http.ResponseWriter, r *http.Request, status int, payload map[string]any) {
	body, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func writeLoginPage(w http.ResponseWriter, r *http.Request, status int, loginHTML []byte, errMsg string) {
	body := loginHTML
	if errMsg != "" {
		snippet := []byte(`<div class="err-box" role="alert">` + html.EscapeString(errMsg) + `</div>`)
		body = bytes.Replace(loginHTML, []byte(authErrorMarker), snippet, 1)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func (a *uiAuth) writeUnauthorizedJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="reloc"`)
	writeJSONResponse(w, r, http.StatusUnauthorized, map[string]any{
		"success": false,
		"error":   "未认证，请先登录",
	})
}

func extractLoginToken(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		return ""
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return ""
		}
		return body.Token
	}
	vals, err := url.ParseQuery(string(raw))
	if err != nil {
		return ""
	}
	return vals.Get("token")
}

func (a *uiAuth) handleLogin(w http.ResponseWriter, r *http.Request, loginHTML []byte) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !a.Enabled() || a.isAuthenticated(r) {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		writeLoginPage(w, r, http.StatusOK, loginHTML, "")
	case http.MethodPost:
		wantsJSON := clientWantsJSON(r)
		if !a.Enabled() {
			if wantsJSON {
				writeJSONResponse(w, r, http.StatusOK, map[string]any{"success": true})
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		clientIP := hostOnly(r.RemoteAddr)
		if clientIP == "" {
			clientIP = "unknown"
		}
		if !a.checkRateLimit(clientIP) {
			const msg = "尝试次数过多，请稍后再试"
			if wantsJSON {
				writeJSONResponse(w, r, http.StatusTooManyRequests, map[string]any{"success": false, "error": msg})
				return
			}
			writeLoginPage(w, r, http.StatusTooManyRequests, loginHTML, msg)
			return
		}
		token := extractLoginToken(r)
		if !a.verifyToken(token) {
			a.recordFailure(clientIP)
			const msg = "密码错误"
			if wantsJSON {
				writeJSONResponse(w, r, http.StatusUnauthorized, map[string]any{"success": false, "error": msg})
				return
			}
			writeLoginPage(w, r, http.StatusUnauthorized, loginHTML, msg)
			return
		}
		a.clearFailures(clientIP)
		sid, err := a.createSession()
		if err != nil {
			const msg = "创建会话失败"
			if wantsJSON {
				writeJSONResponse(w, r, http.StatusInternalServerError, map[string]any{"success": false, "error": msg})
				return
			}
			writeLoginPage(w, r, http.StatusInternalServerError, loginHTML, msg)
			return
		}
		a.setSessionCookie(w, r, sid)
		if wantsJSON {
			writeJSONResponse(w, r, http.StatusOK, map[string]any{"success": true})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *uiAuth) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		a.revokeSession(c.Value)
	}
	a.clearSessionCookie(w, r)
	w.Header().Set("Cache-Control", "no-store")
	if clientWantsJSON(r) {
		writeJSONResponse(w, r, http.StatusOK, map[string]any{"success": true})
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *uiAuth) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSONResponse(w, r, http.StatusOK, map[string]any{
		"authEnabled":   a.Enabled(),
		"authenticated": a.isAuthenticated(r),
	})
}

type proxyAuth struct {
	enabled  bool
	credHash [32]byte
}

func newProxyAuth(spec string) (*proxyAuth, error) {
	if spec == "" {
		return &proxyAuth{}, nil
	}
	user, pass, ok := strings.Cut(spec, ":")
	if !ok || user == "" || pass == "" {
		return nil, errors.New("代理认证格式无效，应为 用户名:密码")
	}
	return &proxyAuth{
		enabled:  true,
		credHash: sha256.Sum256([]byte(user + ":" + pass)),
	}, nil
}

func (p *proxyAuth) Enabled() bool {
	return p != nil && p.enabled
}

func (p *proxyAuth) checkRequest(r *http.Request) bool {
	if !p.Enabled() {
		return true
	}
	if r == nil {
		return false
	}
	hdr := r.Header.Get("Proxy-Authorization")
	if len(hdr) <= 6 || !strings.EqualFold(hdr[:6], "Basic ") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[6:]))
	if err != nil {
		return false
	}
	sum := sha256.Sum256(decoded)
	return subtle.ConstantTimeCompare(p.credHash[:], sum[:]) == 1
}

func writeProxyAuthRequired(w io.Writer) {
	_, _ = io.WriteString(w, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"reloc\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}
