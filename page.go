package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

//go:embed web/index.html
var pageHTML []byte

//go:embed web/login.html
var loginHTML []byte

func (s *server) uiHandler() http.Handler {
	if s.uiMux != nil {
		return s.uiMux
	}
	return s.buildUIHandler()
}

func (s *server) buildUIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/reloc-settings/save", s.handleSettingsHTTP)
	mux.HandleFunc("/reloc-locations", s.handleLocationsHTTP)
	mux.HandleFunc("/reloc-search", s.handleSearchHTTP)
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		s.auth.handleLogin(w, r, loginHTML)
	})
	mux.HandleFunc("/logout", s.auth.handleLogout)
	mux.HandleFunc("/auth/status", s.auth.handleAuthStatus)
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if s.auth.Enabled() && !s.auth.isAuthenticated(r) {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(pageHTML)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(pageHTML)
	})
	return mux
}

type responseBuffer struct {
	header      http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
}

func newResponseBuffer() *responseBuffer {
	return &responseBuffer{header: make(http.Header)}
}

func (rb *responseBuffer) Header() http.Header {
	return rb.header
}

func (rb *responseBuffer) WriteHeader(code int) {
	if rb.wroteHeader {
		return
	}
	rb.status = code
	rb.wroteHeader = true
}

func (rb *responseBuffer) Write(p []byte) (int, error) {
	if !rb.wroteHeader {
		rb.WriteHeader(http.StatusOK)
	}
	return rb.body.Write(p)
}

func serveHTTPToResponse(req *http.Request, h http.Handler) *http.Response {
	r := req
	if req.URL.Path == "" || req.Host == "" {
		cp := *req
		if req.URL != nil {
			u := *req.URL
			if u.Path == "" {
				u.Path = "/"
			}
			cp.URL = &u
		}
		if cp.Host == "" && cp.URL != nil {
			cp.Host = cp.URL.Host
		}
		r = &cp
	}

	rb := newResponseBuffer()
	h.ServeHTTP(rb, r)

	code := rb.status
	if !rb.wroteHeader {
		code = http.StatusOK
	}
	hdr := rb.header
	hdr.Del("Transfer-Encoding")
	hdr.Del("Connection")
	clHeader := hdr.Get("Content-Length")
	hdr.Del("Content-Length")

	resp := &http.Response{
		Status:     fmt.Sprintf("%d %s", code, http.StatusText(code)),
		StatusCode: code,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     hdr,
		Request:    req,
	}

	switch {
	case req.Method == http.MethodHead:
		resp.Body = http.NoBody
		if n, err := strconv.ParseInt(clHeader, 10, 64); err == nil && n >= 0 {
			resp.ContentLength = n
		} else {
			resp.ContentLength = int64(rb.body.Len())
		}
	case code == http.StatusNoContent || code == http.StatusNotModified || (code >= 100 && code < 200):
		resp.Body = http.NoBody
		resp.ContentLength = 0
	default:
		b := rb.body.Bytes()
		resp.Body = io.NopCloser(bytes.NewReader(b))
		resp.ContentLength = int64(len(b))
	}
	return resp
}
