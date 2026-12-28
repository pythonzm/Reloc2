package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

const defaultCertReloadInterval = 30 * time.Second

type certReloader struct {
	certPath string
	keyPath  string
	logf     func(format string, args ...any)
	interval time.Duration
	now      func() time.Time

	mu          sync.Mutex
	cert        *tls.Certificate
	certModTime time.Time
	keyModTime  time.Time
	lastCheck   time.Time
}

func newCertReloader(certPath, keyPath string, logf func(string, ...any)) (*certReloader, error) {
	if certPath == "" && keyPath == "" {
		return nil, errors.New("未指定 TLS 证书与私钥路径")
	}
	if certPath == "" || keyPath == "" {
		return nil, errors.New("TLS 证书和私钥路径必须同时提供")
	}
	if logf == nil {
		logf = log.Printf
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("加载 TLS 证书/私钥失败: %w", err)
	}
	certInfo, err := os.Stat(certPath)
	if err != nil {
		return nil, fmt.Errorf("读取 TLS 证书文件状态失败: %w", err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("读取 TLS 私钥文件状态失败: %w", err)
	}
	now := time.Now()
	return &certReloader{
		certPath:    certPath,
		keyPath:     keyPath,
		logf:        logf,
		interval:    defaultCertReloadInterval,
		now:         time.Now,
		cert:        &cert,
		certModTime: certInfo.ModTime(),
		keyModTime:  keyInfo.ModTime(),
		lastCheck:   now,
	}, nil
}

func (cr *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now()
	if cr.now != nil {
		now = cr.now()
	}
	cr.mu.Lock()
	defer cr.mu.Unlock()
	if now.Sub(cr.lastCheck) < cr.interval {
		return cr.cert, nil
	}
	cr.lastCheck = now
	certInfo, err1 := os.Stat(cr.certPath)
	keyInfo, err2 := os.Stat(cr.keyPath)
	if err1 != nil || err2 != nil {
		cr.logf("[TLS] 检查证书文件状态失败，继续使用旧证书: certErr=%v keyErr=%v", err1, err2)
		return cr.cert, nil
	}
	if certInfo.ModTime().Equal(cr.certModTime) && keyInfo.ModTime().Equal(cr.keyModTime) {
		return cr.cert, nil
	}
	next, err := tls.LoadX509KeyPair(cr.certPath, cr.keyPath)
	if err != nil {
		cr.logf("[TLS] 热重载证书失败，继续使用旧证书: %v", err)
		return cr.cert, nil
	}
	cr.cert = &next
	cr.certModTime = certInfo.ModTime()
	cr.keyModTime = keyInfo.ModTime()
	cr.logf("[TLS] 已热重载证书: %s", cr.certPath)
	return cr.cert, nil
}

func newProxyTLSConfig(certPath, keyPath string, logf func(string, ...any)) (*tls.Config, error) {
	reloader, err := newCertReloader(certPath, keyPath, logf)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		GetCertificate: reloader.GetCertificate,
		MinVersion:     tls.VersionTLS12,
		// Force HTTP/1.1 so handleProxyConn's http.ReadRequest parses proxy requests.
		NextProtos: []string{"http/1.1"},
	}, nil
}

func newUITLSConfig(certPath, keyPath string, logf func(string, ...any)) (*tls.Config, error) {
	reloader, err := newCertReloader(certPath, keyPath, logf)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		GetCertificate: reloader.GetCertificate,
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
	}, nil
}
