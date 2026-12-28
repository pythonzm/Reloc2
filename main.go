package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func main() {
	addr := flag.String("addr", "0.0.0.0:8463", "监听地址（HTTP/HTTPS 代理 / 透明模式）")
	uiAddr := flag.String("ui", "0.0.0.0:8464", "选点页面与设置 API 监听地址（留空关闭独立 UI 端口）")
	uiToken := flag.String("ui-token", "", "Web 选点页面与设置 API 访问密码/令牌（也可设环境变量 RELOC_UI_TOKEN；留空关闭认证）")
	proxyAuth := flag.String("proxy-auth", "", "HTTP/HTTPS 代理认证（格式 用户名:密码；也可设环境变量 RELOC_PROXY_AUTH；留空关闭）")
	onlyReloc := flag.Bool("only-reloc", false, "仅放行 5 个定位域名，拒绝转发其他一切域名（也可设 RELOC_ONLY_RELOC=1）")
	tlsCert := flag.String("tls-cert", "", "同时为代理与 Web UI 启用 TLS 的证书路径（也可设 RELOC_TLS_CERT）")
	tlsKey := flag.String("tls-key", "", "同时为代理与 Web UI 启用 TLS 的私钥路径（也可设 RELOC_TLS_KEY）")
	proxyTLSCert := flag.String("proxy-tls-cert", "", "单独为代理端口启用 HTTPS TLS 的证书路径（覆盖 -tls-cert；也可设 RELOC_PROXY_TLS_CERT）")
	proxyTLSKey := flag.String("proxy-tls-key", "", "单独为代理端口启用 HTTPS TLS 的私钥路径（覆盖 -tls-key；也可设 RELOC_PROXY_TLS_KEY）")
	uiTLSCert := flag.String("ui-tls-cert", "", "单独为 Web UI 端口启用 HTTPS TLS 的证书路径（覆盖 -tls-cert；也可设 RELOC_UI_TLS_CERT）")
	uiTLSKey := flag.String("ui-tls-key", "", "单独为 Web UI 端口启用 HTTPS TLS 的私钥路径（覆盖 -tls-key；也可设 RELOC_UI_TLS_KEY）")
	amapKey := flag.String("amap-key", "", "高德 Web 服务 API Key（用于国内精准地点搜索，也可设环境变量 RELOC_AMAP_KEY）")
	statePath := flag.String("state", "reloc-state.json", "目标坐标状态文件路径")
	transparent := flag.Bool("transparent", false, "透明模式：直接接受被重定向的 TLS 连接，按 SNI 选择目标")
	control := flag.Bool("control", false, "调试：使用可解析的自签名叶证书而不是畸形叶证书")
	lanIP := flag.String("lan-ip", "", "覆盖自动检测并打印的局域网 IP")
	flag.Parse()

	token := firstNonEmpty(*uiToken, os.Getenv("RELOC_UI_TOKEN"))
	authEnabled := token != ""

	pAuth := firstNonEmpty(*proxyAuth, os.Getenv("RELOC_PROXY_AUTH"))
	proxyAuthEnabled := pAuth != ""

	restrictReloc := *onlyReloc || envBool("RELOC_ONLY_RELOC")

	sharedCert := firstNonEmpty(*tlsCert, os.Getenv("RELOC_TLS_CERT"))
	sharedKey := firstNonEmpty(*tlsKey, os.Getenv("RELOC_TLS_KEY"))
	if (sharedCert != "") != (sharedKey != "") {
		log.Fatalf("初始化失败: -tls-cert 与 -tls-key 必须同时提供")
	}

	explicitProxyCert := firstNonEmpty(*proxyTLSCert, os.Getenv("RELOC_PROXY_TLS_CERT"))
	explicitProxyKey := firstNonEmpty(*proxyTLSKey, os.Getenv("RELOC_PROXY_TLS_KEY"))
	if (explicitProxyCert != "") != (explicitProxyKey != "") {
		log.Fatalf("初始化失败: -proxy-tls-cert 与 -proxy-tls-key 必须同时提供")
	}
	if *transparent && (explicitProxyCert != "" || explicitProxyKey != "") {
		log.Fatalf("初始化失败: 透明模式（-transparent）不支持外层代理 TLS（-proxy-tls-cert/-proxy-tls-key）")
	}

	pCert := firstNonEmpty(explicitProxyCert, sharedCert)
	pKey := firstNonEmpty(explicitProxyKey, sharedKey)
	if *transparent && (sharedCert != "" || sharedKey != "") {
		log.Printf("提示：透明模式不使用外层代理 TLS，-tls-cert/-tls-key 仅应用于 Web UI")
		pCert, pKey = "", ""
	}

	explicitUICert := firstNonEmpty(*uiTLSCert, os.Getenv("RELOC_UI_TLS_CERT"))
	explicitUIKey := firstNonEmpty(*uiTLSKey, os.Getenv("RELOC_UI_TLS_KEY"))
	if (explicitUICert != "") != (explicitUIKey != "") {
		log.Fatalf("初始化失败: -ui-tls-cert 与 -ui-tls-key 必须同时提供")
	}
	uCert := firstNonEmpty(explicitUICert, sharedCert)
	uKey := firstNonEmpty(explicitUIKey, sharedKey)

	amap := firstNonEmpty(*amapKey, os.Getenv("RELOC_AMAP_KEY"))
	amapEnabled := amap != ""

	log.SetFlags(log.LstdFlags)

	var proxyTLSCfg *tls.Config
	var err error
	if pCert != "" || pKey != "" {
		proxyTLSCfg, err = newProxyTLSConfig(pCert, pKey, log.Printf)
		if err != nil {
			log.Fatalf("代理 TLS 初始化失败: %v", err)
		}
	}

	var uiTLSCfg *tls.Config
	if *uiAddr != "" && (uCert != "" || uKey != "") {
		uiTLSCfg, err = newUITLSConfig(uCert, uKey, log.Printf)
		if err != nil {
			log.Fatalf("Web UI TLS 初始化失败: %v", err)
		}
	}

	store := newStateStore(*statePath, log.Printf)
	srv, err := newServer(serverConfig{
		transparent: *transparent,
		control:     *control,
		uiToken:     token,
		proxyAuth:   pAuth,
		onlyReloc:   restrictReloc,
		amapKey:     amap,
		logger:      log.Default(),
	}, store)
	if err != nil {
		log.Fatalf("初始化失败: %v", err)
	}
	if *lanIP != "" {
		srv.lanIP = *lanIP
	}

	var uiLn net.Listener
	if *uiAddr != "" {
		uiLn, err = net.Listen("tcp", *uiAddr)
		if err != nil {
			log.Fatalf("选点页面监听 %s 失败: %v", *uiAddr, err)
		}
		uiSrv := &http.Server{Handler: srv.uiHandler(), ReadHeaderTimeout: 10 * time.Second}
		if uiTLSCfg != nil {
			uiSrv.TLSConfig = uiTLSCfg
			go func() {
				if err := uiSrv.ServeTLS(uiLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("选点页面服务退出: %v", err)
				}
			}()
		} else {
			go func() {
				if err := uiSrv.Serve(uiLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("选点页面服务退出: %v", err)
				}
			}()
		}
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("代理监听 %s 失败: %v", *addr, err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			switch {
			case *transparent:
				go srv.handleTransparentConn(conn)
			case proxyTLSCfg != nil:
				go srv.handleProxyTLSConn(conn, proxyTLSCfg)
			default:
				go srv.handleProxyConn(conn)
			}
		}
	}()

	proxyPort := portOf(ln.Addr().String())
	uiPort := ""
	if uiLn != nil {
		uiPort = portOf(uiLn.Addr().String())
	} else {
		uiPort = portOf(*uiAddr)
	}
	modeLabel := "HTTP 代理"
	if *transparent {
		modeLabel = "透明"
	} else if proxyTLSCfg != nil {
		modeLabel = "HTTPS 代理"
	}
	log.Printf("RELOC 复活代理已启动：%s 模式，代理端口 %s，选点页面端口 %s，代理认证：%s，仅定位域名：%s，Web 认证：%s，Web TLS：%s，高德搜索：%s",
		modeLabel, proxyPort, uiPort,
		boolLabel(proxyAuthEnabled),
		boolLabel(restrictReloc),
		boolLabel(authEnabled),
		boolLabel(uiTLSCfg != nil),
		boolLabel(amapEnabled))
	printInstructions(srv.lanIP, proxyPort, uiPort, *transparent, *control, authEnabled, proxyAuthEnabled, restrictReloc, proxyTLSCfg != nil, uiTLSCfg != nil, amapEnabled)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Printf("收到退出信号，正在关闭...")
	_ = ln.Close()
	if uiLn != nil {
		_ = uiLn.Close()
	}
}

func boolLabel(v bool) string {
	if v {
		return "已启用"
	}
	return "未启用"
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return port
}

func printInstructions(ip, proxyPort, uiPort string, transparent, control, authEnabled, proxyAuthEnabled, onlyReloc, proxyTLS, uiTLS, amapEnabled bool) {
	if ip == "" {
		ip = "127.0.0.1"
	}
	uiScheme := "http"
	if uiTLS {
		uiScheme = "https"
	}
	fmt.Fprintf(os.Stderr, "\n============================================================\n")
	fmt.Fprintf(os.Stderr, " RELOC 复活版（CVE-2026-114015 + Apple 网络定位改写）\n")
	fmt.Fprintf(os.Stderr, "============================================================\n")
	fmt.Fprintf(os.Stderr, " 仅适用于尚未修复 CVE-2026-114015 的 iPhone / iPad。\n")
	fmt.Fprintf(os.Stderr, " iOS/iPadOS 27.3.1、18.7.13、17.7.12 起已修复，无法使用。\n\n")
	if control {
		fmt.Fprintf(os.Stderr, " [调试] 当前发送的是可解析的自签名叶证书（对照组），\n")
		fmt.Fprintf(os.Stderr, " 正常客户端会直接拒绝，无法完成绕过。\n\n")
	}
	if transparent {
		fmt.Fprintf(os.Stderr, " 透明模式：监听 %s，按 TLS SNI 仅对 RELOC 域名做 MITM，\n", proxyPort)
		if onlyReloc {
			fmt.Fprintf(os.Stderr, " 其余 TLS 连接将被直接拒绝（-only-reloc）。\n")
		} else {
			fmt.Fprintf(os.Stderr, " 其余 TLS 连接按 SNI 直通源站。\n")
		}
		fmt.Fprintf(os.Stderr, " 可配合 CVE-2026-114015 的 arpspoof 助手使用：把本程序\n")
		fmt.Fprintf(os.Stderr, " 链接或复制为 google_server，并保持 -transparent 参数。\n")
	} else if proxyTLS {
		fmt.Fprintf(os.Stderr, " HTTPS 代理模式：端口 %s（TLS 加密，客户端请选 HTTPS 节点类型）\n", proxyPort)
		if proxyAuthEnabled {
			fmt.Fprintf(os.Stderr, " 代理认证：已启用（Basic Auth，客户端填入配置的用户名和密码）\n")
		} else {
			fmt.Fprintf(os.Stderr, " 代理认证：未启用（公网部署建议同时开启 -proxy-auth）\n")
		}
		if onlyReloc {
			fmt.Fprintf(os.Stderr, " 域名限制：已启用（仅放行 5 个定位域名）\n")
		}
	} else {
		fmt.Fprintf(os.Stderr, " 1. iPhone 与本机连接同一 Wi-Fi（关闭 VPN / iCloud 专用代理）\n")
		fmt.Fprintf(os.Stderr, " 2. iPhone：设置 → Wi-Fi → (i) → 配置代理 → 手动\n")
		authText := "关闭"
		if proxyAuthEnabled {
			authText = "开启（填入 -proxy-auth 用户名与密码）"
		}
		fmt.Fprintf(os.Stderr, "      服务器：%s    端口：%s    认证：%s\n", ip, proxyPort, authText)
		if onlyReloc {
			fmt.Fprintf(os.Stderr, "      注意：已开启 -only-reloc，仅放行 5 个定位域名\n")
		}
		fmt.Fprintf(os.Stderr, " 3. iPhone Safari 打开选点页面：%s://%s:%s/\n", uiScheme, ip, uiPort)
		if !uiTLS {
			fmt.Fprintf(os.Stderr, "    （也可打开 http://reloc.setup/，务必使用 http://）\n")
		}
		fmt.Fprintf(os.Stderr, " 4. 在地图上选点，点击「储存到设备」\n")
		fmt.Fprintf(os.Stderr, " 5. 刷新定位：关闭「定位服务」→ 飞行模式（确认 Wi-Fi、蓝牙关闭）\n")
		fmt.Fprintf(os.Stderr, "    → 等 10 秒 → 关闭飞行模式 → 等代理恢复 → 重新打开「定位服务」\n")
		fmt.Fprintf(os.Stderr, " 6. 验证完成后把「配置代理」改回关闭\n")
	}
	if uiPort != "" {
		fmt.Fprintf(os.Stderr, "\n 选点页面（本机）：%s://127.0.0.1:%s/\n", uiScheme, uiPort)
	}
	if authEnabled {
		fmt.Fprintf(os.Stderr, " Web 认证：已启用（访问页面需输入密码；API 支持 Bearer / X-Reloc-Token 请求头）\n")
	}
	if amapEnabled {
		fmt.Fprintf(os.Stderr, " 地点搜索：高德 Web 服务（已启用，无结果时自动回退 OSM）\n")
	} else {
		fmt.Fprintf(os.Stderr, " 地点搜索：OpenStreetMap Nominatim（可通过 -amap-key 启用高德搜索）\n")
	}
	fmt.Fprintf(os.Stderr, " 设置 API 路径：/reloc-settings/save（支持 save / query / clear）\n")
	fmt.Fprintf(os.Stderr, " 按 Ctrl-C 退出\n\n")
}
