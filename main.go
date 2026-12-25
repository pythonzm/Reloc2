package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	addr := flag.String("addr", "0.0.0.0:8463", "监听地址（HTTP 代理 / 透明模式）")
	uiAddr := flag.String("ui", "0.0.0.0:8464", "选点页面与设置 API 监听地址（留空关闭独立 UI 端口）")
	uiToken := flag.String("ui-token", "", "Web 选点页面与设置 API 访问密码/令牌（也可设环境变量 RELOC_UI_TOKEN；留空关闭认证）")
	amapKey := flag.String("amap-key", "", "高德 Web 服务 API Key（用于国内精准地点搜索，也可设环境变量 RELOC_AMAP_KEY）")
	statePath := flag.String("state", "reloc-state.json", "目标坐标状态文件路径")
	transparent := flag.Bool("transparent", false, "透明模式：直接接受被重定向的 TLS 连接，按 SNI 选择目标")
	control := flag.Bool("control", false, "调试：使用可解析的自签名叶证书而不是畸形叶证书")
	lanIP := flag.String("lan-ip", "", "覆盖自动检测并打印的局域网 IP")
	flag.Parse()

	token := *uiToken
	if token == "" {
		token = os.Getenv("RELOC_UI_TOKEN")
	}
	authEnabled := token != ""

	amap := *amapKey
	if amap == "" {
		amap = os.Getenv("RELOC_AMAP_KEY")
	}
	amapEnabled := amap != ""

	log.SetFlags(log.LstdFlags)
	store := newStateStore(*statePath, log.Printf)
	srv, err := newServer(serverConfig{
		transparent: *transparent,
		control:     *control,
		uiToken:     token,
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
		go func() {
			if err := uiSrv.Serve(uiLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("选点页面服务退出: %v", err)
			}
		}()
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
			if *transparent {
				go srv.handleTransparentConn(conn)
			} else {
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
	log.Printf("RELOC 复活代理已启动：%s 模式，代理端口 %s，选点页面端口 %s，Web 认证：%s，高德搜索：%s",
		map[bool]string{true: "透明", false: "HTTP 代理"}[*transparent], proxyPort, uiPort,
		map[bool]string{true: "已启用", false: "未启用"}[authEnabled],
		map[bool]string{true: "已启用", false: "未启用"}[amapEnabled])
	printInstructions(srv.lanIP, proxyPort, uiPort, *transparent, *control, authEnabled, amapEnabled)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Printf("收到退出信号，正在关闭...")
	_ = ln.Close()
	if uiLn != nil {
		_ = uiLn.Close()
	}
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return port
}

func printInstructions(ip, proxyPort, uiPort string, transparent, control, authEnabled, amapEnabled bool) {
	if ip == "" {
		ip = "127.0.0.1"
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
		fmt.Fprintf(os.Stderr, " 其余 TLS 连接按 SNI 直通源站。\n")
		fmt.Fprintf(os.Stderr, " 可配合 CVE-2026-114015 的 arpspoof 助手使用：把本程序\n")
		fmt.Fprintf(os.Stderr, " 链接或复制为 google_server，并保持 -transparent 参数。\n")
	} else {
		fmt.Fprintf(os.Stderr, " 1. iPhone 与本机连接同一 Wi-Fi（关闭 VPN / iCloud 专用代理）\n")
		fmt.Fprintf(os.Stderr, " 2. iPhone：设置 → Wi-Fi → (i) → 配置代理 → 手动\n")
		fmt.Fprintf(os.Stderr, "      服务器：%s    端口：%s    认证：关闭\n", ip, proxyPort)
		fmt.Fprintf(os.Stderr, " 3. iPhone Safari 打开选点页面：http://%s:%s/\n", ip, uiPort)
		fmt.Fprintf(os.Stderr, "    （也可打开 http://reloc.setup/，务必使用 http://）\n")
		fmt.Fprintf(os.Stderr, " 4. 在地图上选点，点击「储存到设备」\n")
		fmt.Fprintf(os.Stderr, " 5. 刷新定位：关闭「定位服务」→ 飞行模式（确认 Wi-Fi、蓝牙关闭）\n")
		fmt.Fprintf(os.Stderr, "    → 等 10 秒 → 关闭飞行模式 → 等代理恢复 → 重新打开「定位服务」\n")
		fmt.Fprintf(os.Stderr, " 6. 验证完成后把「配置代理」改回关闭\n")
	}
	if uiPort != "" {
		fmt.Fprintf(os.Stderr, "\n 选点页面（本机）：http://127.0.0.1:%s/\n", uiPort)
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
