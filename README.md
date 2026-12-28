# Reloc (SSL By Pass)

基于 **CVE-2026-114015 畸形叶证书绕过** 与 **Apple 网络定位（`/clls/wloc`）响应改写** 的独立 Go 代理工具，纯标准库实现，无第三方依赖。

- **HTTP CONNECT 代理**（默认 `0.0.0.0:8463`）：仅对 5 个 Apple 定位域名执行 MITM，其余流量直接隧道透传；
- **Web 选点页与设置 API**（默认 `0.0.0.0:8464`）：地图选点、地点搜索、精度与随机扰动、常用地址收藏（服务端持久化，清理浏览器缓存不丢失）、查询与清除；
- **零客户端证书**：iPhone 无需安装 CA 描述文件，无需代理工具开启 MITM；
- **多端兼容**：支持 Wi‑Fi 手动代理、Surge / Loon / Egern / Stash / Shadowrocket / Quantumult X 分流（含 Tailscale），以及 Linux 透明模式。

> [!WARNING]
> 仅限用于你拥有或获明确授权的设备与网络。使用前请先确认下方「适用范围」。

## 适用范围

| 系统版本 | 可用性 |
| --- | --- |
| 未修复 CVE-2026-114015 的 iOS / iPadOS（如 iOS 26.x、27.0–27.3 及更早） | ✅ 已实测 |
| 已修复版本：iOS / iPadOS **27.3.1**、**18.7.13**、**17.7.12** 及之后（含对应 macOS） | ❌ 不可用（TLS 握手会被拒绝） |
| 未修复 CVE 的 macOS（本机实测验证） | ✅ 已实测 |

- 仅修改 **Wi‑Fi / 基站网络定位**（`gs-loc` 返回值），**不是 GPS 硬件定位**；室外 GPS 信号强时仍会回到真实位置。
- 该工具利用系统证书解析漏洞进行 MITM，不是“破解证书固定”；已修复系统无法通过配置绕过。
- 仅拦截下列 5 个域名，且仅改写 `/clls/wloc` 的 HTTP `200` 响应，其余路径原样透传：

```text
gs-loc.apple.com
gs-loc-cn.apple.com
gsp-ssl.ls.apple.com
bluedot.is.autonavi.com
bluedot.is.autonavi.com.gds.alibabadns.com
```

## 快速开始

需要 **Go 1.22+**。

```sh
go build -o reloc-revived .
go test ./...
./reloc-revived
```

如部署在常在线的 Linux VPS / NAS / 树莓派 / 软路由上，可直接交叉编译：

```sh
GOOS=linux GOARCH=amd64 go build -o reloc-revived-linux-amd64 .
GOOS=linux GOARCH=arm64 go build -o reloc-revived-linux-arm64 .
```

默认监听：

- `0.0.0.0:8463`：代理端口（透明模式下为 TLS 监听端口）
- `0.0.0.0:8464`：选点页与设置 API 端口

## 使用方式

### 方式一：iPhone Wi‑Fi 手动代理

1. 确保 iPhone 与运行 `reloc-revived` 的设备处于同一 Wi‑Fi（关闭 VPN / iCloud 专用代理）。
2. **设置 → Wi‑Fi → (i) → 配置代理 → 手动**：
   - 服务器：运行设备的局域网 IP（见启动日志）
   - 端口：`8463`
   - 认证：关闭
3. Safari 打开 `http://<局域网 IP>:8464/`（或 `http://reloc.setup/`，**必须用 http**）。
4. 选点、按需设置精度（米）与扰动半径（米，`0` 为关闭），点击 **「储存到设备」**。
5. **刷新定位**：关闭「定位服务」→ 开启飞行模式（确认 **Wi‑Fi 与蓝牙均关闭**）→ 等约 10 秒 → 关闭飞行模式 → 等待代理恢复 → 重新开启「定位服务」。
6. 用完后把「配置代理」改回关闭；点击 **「清除 / 恢复真实定位」** 可立即恢复原样透传。

### 方式二：代理软件分流 + Tailscale（推荐，支持蜂窝网络）

服务端 `reloc-revived` 只是标准 HTTP CONNECT 代理。通过代理软件内置的 Tailscale 能力，iPhone 可在 Wi‑Fi 和蜂窝网络下无缝访问 Mac / VPS / 软路由上的 `reloc-revived`。

#### Surge 配置步骤

1. **启动服务**：在 Mac / 服务器上运行 `./reloc-revived`（监听 `0.0.0.0:8463` 与 `0.0.0.0:8464`）。
2. **（仅跨网络 / 蜂窝网络）开启服务端入站**
   - 若服务端直接运行**官方 Tailscale**，天然支持入站，跳过此步；
   - 若服务端使用 **Surge Mac 内置 Tailscale**，在对应 `[Tailscale ...]` 段添加 `allow-peer-access = true`，并在 `[Rule]` 顶部添加 `IP-CIDR,<Tailscale IP>/32,DIRECT,no-resolve`。
3. **在 iPhone `[Proxy]` 添加上游策略**
   - 同一局域网直连（实际使用时将 `0.0.0.0` 替换为可访问的局域网 IP）：
     ```ini
     RELOC-Revived = http, 0.0.0.0, 8463
     ```
   - Tailscale 跨网络访问（Wi‑Fi / 蜂窝通用）：
     ```ini
     RELOC-Revived = http, <Tailscale IP>, 8463, underlying-proxy=Tailscale
     ```
4. **添加分流规则**（二选一）
   - 安装并启用 [`surge/reloc-revived.sgmodule`](surge/reloc-revived.sgmodule)；
   - 或在 iPhone `[Rule]` 顶部手动添加 5 条 `DOMAIN` 规则，策略指向 `RELOC-Revived`。
5. **清理冲突配置**：停用旧的同类定位模块，确保 `[MITM] hostname` 不包含上述 5 个域名，并将 iPhone Wi‑Fi 手动代理改回 **关闭**。
6. **选点与验证**：Safari 打开 `http://0.0.0.0:8464/`（替换为实际 IP；Tailscale 方案用 `http://<Tailscale IP>:8464/`）保存坐标并刷新定位。在 `reloc-revived.log` 中看到 `使用畸形证书 MITM` 与 `RELOC 已改写` 即为生效。

详细 Tailscale 参数、排查命令与安全说明见 [`surge/README.md`](surge/README.md)。

#### 其他 iOS 代理软件兼容性

只要客户端满足 **① 内置 Tailscale** 且 **② 支持将 HTTP 代理经 Tailscale 发出**，即可直接复用同一个服务端（服务端无需任何改动）。

| 客户端 | 内置 Tailscale（出站） | 链式代理参数 | 服务端入站开关（仅作被访问端时） | 能否复刻 |
| --- | --- | --- | --- | --- |
| **Surge** | ✅ 原生 `tailscale` 策略 | `underlying-proxy` | `allow-peer-access = true` | ✅ |
| **Loon** | ✅ 3.5.4+ 原生 `tailscale` 节点 | `[Proxy Chain]`（`入口, 出口`） | `allow-inbound=true` | ✅ |
| **Egern** | ✅ 1.30.0+ / 2.22.0+ 原生 Tailscale | `prev_hop` | 支持入站（默认关） | ✅ |
| **Stash** | ✅ 3.4.1+ 原生 `type: tailscale` | `dialer-proxy` | `accept-inbound: true` | ✅ |
| **Shadowrocket** | ✅ 2.2.91+ / 2.2.92+ 内置 Tailscale | 「代理通过」/ `chain` | 未见明确入站开关（建议仅作手机端） | ✅（仅作发起端） |
| **Quantumult X** | ✅ 1.10.0 (978)+ TestFlight 内置 Tailscale | 规则加 `via-interface=%TUN%` | —（仅作发起端） | ✅（1.10.0+ TF，见 [#1](https://github.com/Reukix/Reloc2/issues/1)） |

> [!TIP]
> **关于入站**：流量方向固定为 `iPhone（出站） → 服务端（入站）`。**iPhone 端永远不需要开启入站**；只有运行 `reloc-revived` 的那一端才需要入站（建议直接使用官方 Tailscale，或按上表开启对应开关）。

其他客户端核心写法示例：

- **Loon**：
  ```ini
  [Proxy]
  Tailscale = tailscale, hostname=loon-ios
  RELOC-HTTP = http, <Tailscale IP>, 8463

  [Proxy Chain]
  RELOC-Revived = Tailscale, RELOC-HTTP
  ```
- **Egern**：
  ```yaml
  proxies:
    - name: RELOC-Revived
      type: http
      server: <Tailscale IP>
      port: 8463
      prev_hop: "Tailscale"
  ```
- **Stash**：定义 `type: tailscale` 节点后，在 HTTP 代理节点上配置 `dialer-proxy: <Tailscale 节点名>`。
- **Shadowrocket**：在设置中启用内置 Tailscale，添加指向 `<Tailscale IP>:8463` 的 HTTP 节点，并在「代理通过」中选择 Tailscale。
- **Quantumult X**：需 **1.10.0 (978)+ TestFlight**，在 **设置 → 其他设置 → VPN → Tailscale** 中开启并用 Auth Key 注册加入 tailnet（支持官方与自托管控制服务器）；在 `[server_local]` 添加指向 `<Tailscale IP>:8463` 的 HTTP 节点（如命名为 `RELOC-Revived`）。**关键**：QX 内置 Tailscale 挂在 TUN 的 IP 层，而上游代理出站连接默认绕过 TUN，因此需在 `[filter_local]` 分流规则末尾加上 `via-interface=%TUN%` 强制送回 TUN 以进入 Tailscale 隧道（参考 [#1](https://github.com/Reukix/Reloc2/issues/1)）：
  ```ini
  [filter_local]
  host, gs-loc.apple.com, RELOC-Revived, via-interface=%TUN%
  host, gs-loc-cn.apple.com, RELOC-Revived, via-interface=%TUN%
  host, gsp-ssl.ls.apple.com, RELOC-Revived, via-interface=%TUN%
  host, bluedot.is.autonavi.com, RELOC-Revived, via-interface=%TUN%
  host, bluedot.is.autonavi.com.gds.alibabadns.com, RELOC-Revived, via-interface=%TUN%
  ```

若某客户端显式链式转发报错，可去掉链式字段，改用 `IP-CIDR,<Tailscale IP>/32,<Tailscale 节点>,no-resolve` 按路由分流测试。

### 方式三：透明模式 / ARP 欺骗（Linux）

无需在 iPhone 上设置代理，可配合 `CVE-2026-114015/arpspoof` 助手使用（需 Linux、root、`iptables` / `ettercap` / `arping`）：

```sh
go build -o reloc-revived .
ln -sf "$PWD/reloc-revived" /usr/local/bin/google_server

cd ../CVE-2026-114015
sudo ./arpspoof/arpspoof-mitm.sh -t <iPhone 的 IPv4>
```

- 助手将手机 TCP 443 重定向到本机 `8463`，并拒绝 UDP 443（促使 HTTP/3 回退到 TCP）；仅支持 IPv4。
- 透明模式读取 TLS ClientHello SNI：命中目标域名则 MITM，其余域名按 SNI 直通源站，无 SNI 直接关闭。
- 选点页仍通过 `http://<局域网 IP>:8464/` 访问。

### 方式四：公网直接部署（无需 Tailscale）

若不想使用 Tailscale，可将 `reloc-revived` 直接部署到带域名和 TLS 证书（如 Let's Encrypt）的公网服务器。**务必同时开启代理认证、`-only-reloc` 域名白名单、Web 认证与 TLS 加密**：

```ini
# /etc/systemd/system/reloc-revived.service
[Service]
Type=simple
Environment="RELOC_UI_TOKEN=换成你的强密码"
Environment="RELOC_PROXY_AUTH=reloc:换成你的代理强密码"
Environment="RELOC_ONLY_RELOC=1"
Environment="RELOC_AMAP_KEY=可选高德Web服务Key"
ExecStart=/usr/local/bin/reloc-revived \
  -addr 0.0.0.0:8463 \
  -ui 0.0.0.0:8464 \
  -tls-cert /etc/letsencrypt/live/your.domain/fullchain.pem \
  -tls-key /etc/letsencrypt/live/your.domain/privkey.pem \
  -state /var/lib/reloc/reloc-state.json
Restart=on-failure
RestartSec=3
```

- 证书文件支持**自动热重载**（每 30 秒检查一次文件修改时间），配合 certbot 自动续期无需手动重启。
- **Shadowrocket / Surge 客户端**：节点类型选择 **`HTTPS`**，填入你的域名、端口 `8463`、以及 `-proxy-auth` 的用户名和密码；Safari 打开 `https://your.domain:8464/` 登录选点（HTTPS 下会话 Cookie 自动启用 `Secure`）。
- 仅在有 Nginx/Caddy 反代 Web UI 时，也可以用 `-proxy-tls-cert`/`-proxy-tls-key` 单独给代理启用 TLS，UI 监听 `127.0.0.1:8464` 交给反代。

## 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-addr` | `0.0.0.0:8463` | 代理监听地址（透明模式下为原始 TLS 监听地址） |
| `-ui` | `0.0.0.0:8464` | 选点页与设置 API 独立监听地址；传空字符串可关闭 |
| `-ui-token` | 空（不启用） | Web 选点页与设置 API 访问密码/令牌（也可通过环境变量 `RELOC_UI_TOKEN` 设置，CLI 参数优先） |
| `-proxy-auth` | 空（不启用） | HTTP/HTTPS 代理 Basic 认证（格式 `用户名:密码`，也可设 `RELOC_PROXY_AUTH`） |
| `-only-reloc` | `false` | 仅放行 5 个定位域名，拒绝转发其他一切域名（也可设 `RELOC_ONLY_RELOC=1`） |
| `-tls-cert` / `-tls-key` | 空 | 同时为代理与 Web UI 启用 TLS 的证书与私钥路径（支持热重载；也可设 `RELOC_TLS_CERT` / `RELOC_TLS_KEY`） |
| `-proxy-tls-cert` / `-proxy-tls-key` | 空 | 单独覆盖代理端口 TLS 证书与私钥（启用 HTTPS 代理；也可设 `RELOC_PROXY_TLS_CERT` / `RELOC_PROXY_TLS_KEY`） |
| `-ui-tls-cert` / `-ui-tls-key` | 空 | 单独覆盖 Web UI 端口 TLS 证书与私钥（启用 HTTPS 选点页；也可设 `RELOC_UI_TLS_CERT` / `RELOC_UI_TLS_KEY`） |
| `-amap-key` | 空（使用 OSM） | 高德 **Web服务** API Key（启用高德 POI 精准地点搜索，也可设环境变量 `RELOC_AMAP_KEY`） |
| `-state` | `reloc-state.json` | 目标坐标持久化 JSON 文件路径 |
| `-transparent` | `false` | 透明模式：按 TLS ClientHello SNI 选择 MITM 或直通 |
| `-control` | `false` | 对照调试模式：发送可解析的自签名叶证书（正常系统会拒绝） |
| `-lan-ip` | 自动检测 | 手动覆盖用于日志提示与页面域名识别的局域网 IP |

## 设置 API 与状态文件

接口支持 `GET` 与 `OPTIONS` 预检，返回 `application/json` 及 `Access-Control-Allow-Origin: *`。

| 请求 | 说明 |
| --- | --- |
| `/reloc-settings/save?lon=113.94114&lat=22.544577&acc=25&randomRadius=0` | 保存坐标（`action` 缺省或为 `save`）；支持 `lon/longitude`、`lat/latitude`、`acc/accuracy`，省略 `randomRadius` 时保留原值 |
| `/reloc-settings/save?action=query` | 查询当前坐标；未设置时返回 `{"success":false,"error":"无已保存的坐标"}` |
| `/reloc-settings/save?action=clear` | 清除坐标并恢复透传 |

- 可直接访问 `-ui` 端口（`/`、`/index.html`、`/healthz`、`/reloc-settings/save`、`/reloc-locations`）；
- 经代理以明文 HTTP 访问 `reloc.setup`、`reloc.local`、`reloc`、`localhost`、`127.0.0.1` 或本机局域网 IP 时同样本地返回；
- 经代理 MITM 访问 `https://gs-loc.apple.com/reloc-settings/save` 或 `https://gs-loc-cn.apple.com/reloc-settings/save` 时也会本地应答。

### 常用地址 API（`/reloc-locations`）

收藏的常用地址直接持久化保存在 `-state` 状态文件（默认 `reloc-state.json`）的 `savedLocations` 字段中；清理手机浏览器缓存、换设备或重启服务均不会丢失，执行「清除 / 恢复真实定位」也仅清除当前生效坐标，不会删除收藏列表。开启 `-ui-token` / `RELOC_UI_TOKEN` 后该接口同样受认证保护。

| 请求 | 说明 |
| --- | --- |
| `GET /reloc-locations` | 返回已收藏的常用地址列表（最新收藏排最前，最多 200 条） |
| `POST /reloc-locations` | 新增收藏，JSON 请求体支持 `name`、`latitude`/`lat`、`longitude`/`lon`、`accuracy`/`acc`、`randomRadius` |
| `DELETE /reloc-locations?id=<id>` | 删除指定收藏（也可在 JSON 请求体传 `{"id":"..."}`） |

### 地点搜索 API（`/reloc-search`）与高德地图

- **地图底图**：默认加载**高德矢量图**（免 Key，国内秒开），支持一键切换「高德地图 / 高德卫星 / OSM (海外)」。
- **坐标自动纠偏**：内置高精度 `GCJ-02 ↔ WGS-84` 双向转换（海外坐标自动原样透传）；在高德底图点选/拖拽或通过高德搜索得到的坐标都会自动转换为 **WGS-84** 保存到设备，展示到高德底图时再自动转回 `GCJ-02`。
- **高德 POI 搜索**：传入 `-amap-key <Key>` 或设置 `RELOC_AMAP_KEY=<Key>`（需在高德开放平台申请「**Web服务**」类型 Key）后，`GET /reloc-search?q=<关键词>` 会由服务端代理调用高德搜索并返回多条候选结果；无结果（如海外地名）或未配置 Key 时自动回退 OpenStreetMap Nominatim。该接口同样受 `-ui-token` 认证保护。

### Web 与 API 认证（可选）

传入 `-ui-token <密码>` 或设置环境变量 `RELOC_UI_TOKEN=<密码>` 后，将启用单密码/Token 认证（CLI 参数优先于环境变量，均为空时不启用，保持向后兼容）：

- **覆盖范围**：保护 `-ui` 端口、代理明文访问的 `reloc.setup` 等页面域名，以及 MITM 下的 `/reloc-settings/save`；`/healthz` 保持公开，`/clls/wloc` 定位改写不受影响。
- **浏览器登录**：未登录访问 `/` 或 `/index.html` 会跳转至 `/login`，验证通过后下发 `HttpOnly`、`SameSite=Strict` 会话 Cookie（明文 HTTP 不设 `Secure`，HTTPS 或 `X-Forwarded-Proto: https` 时自动启用 `Secure`），有效期 7 天，点击页面右上角「退出登录」或调用 `POST /logout` 即可注销。
- **脚本 / 快捷指令调用**：支持请求头 `Authorization: Bearer <token>` 或 `X-Reloc-Token: <token>`（不接受 URL query 传参，避免密码出现在请求日志中）。
- **认证状态与防爆破**：`GET /auth/status` 返回 `{"authEnabled":...,"authenticated":...}`；同一 IP 在 1 分钟内连续失败超过 10 次将返回 `429`。

状态文件（`reloc-state.json`）示例：

```json
{
  "longitude": 113.94114,
  "latitude": 22.544577,
  "accuracy": 25,
  "randomRadius": 0,
  "updatedAt": "2026-12-23T03:58:31.123+08:00"
}
```

## 工作原理

1. **畸形叶证书链**：对目标域名建立 TLS 时返回 `[malformedLeaf, ...originChain]`：
   - 第 0 张仅在 outer `SEQUENCE` 内保留 `TBSCertificate`（含 RSA 2048 公钥），省略 `signatureAlgorithm` / `signatureValue`；BoringSSL 可读取公钥完成握手，未修复的 Apple Security 会跳过该证书；
   - 第 1 张起为实时从真实源站抓取的证书链（缓存 1 小时），系统跳过第 0 张后将真实证书当作 leaf 校验通过。
2. **HTTP/1.1 转发**：剥离 hop-by-hop 头并每次新建源站连接（`DisableKeepAlives`），避免 Apple 边缘快速断开空闲连接导致 `POST /clls/wloc` 偶发 `502`。
3. **Protobuf 响应改写**：仅处理 `/clls/wloc` 的 `200` 响应（若为 gzip 则解压后输出并移除 `Content-Encoding`）：
   - 帧结构为 `8 字节头 + 2 字节大端长度 + payload + 尾部`（先试常用偏移，再回退 raw protobuf 扫描）；
   - 改写 Wi‑Fi 记录（顶层 field 2 → field 2 位置）与基站记录（顶层 field 22/24 → field 5 位置）中的 `lat × 1e8`、`lon × 1e8` 与 `accuracy`；
   - 若 `randomRadius > 0`，每次响应在半径内做一次均匀圆盘随机偏移；
   - 未保存坐标、源站非 `200` 或解析失败时均**原样透传**。

### 测试与实测

`go test ./...` 涵盖以下测试：

- `reloc_test.go`：帧 / Wi‑Fi / 基站 / 负坐标 / gzip / 非零偏移 / 扰动 / 畸形叶与对照组单元测试；
- `server_test.go`：设置 API、持久化、HTTP 代理端到端测试、SNI 解析与透明模式测试；
- `reloc_diff_test.go`：可选差分测试（若存在 `../wloc/dist/wloc.js` 与 `jsc`，会逐字节比对 Go 与 JS 输出，否则自动跳过）。

已在 **macOS 27.2.1**（未修复 CVE）上完成 CFNetwork 与真实 `/clls/wloc` 请求验证，并在未修复 CVE 的 **iPhone** 上实测通过：畸形叶模式正常握手并改写坐标（`-control` 对照模式被系统拒绝）；`randomRadius=500`、清除后透传及 `gs-loc-cn.apple.com` 改写均符合预期。

## 常见问题

- **为什么不能做成纯 Surge 模块 / Serverless（如 Cloudflare Workers）？**
  这些工具或平台在用户代码之外终止 TLS 并生成标准证书链，不支持下发缺签名的畸形叶证书 + 实时源站证书链，因此无法完成 CVE-2026-114015 绕过。
- **不想一直开着 Mac 怎么办？**
  `reloc-revived` 为纯 Go 单二进制、占用极低，可交叉编译到任意常在线 Linux 设备（VPS / NAS / 树莓派 / OpenWrt 软路由）配合 Tailscale 使用。
- **升级到 iOS 27.3.1 / 18.7.13 / 17.7.12+ 还能用吗？**
  不能，漏洞修复后 TLS 握手会被系统直接拒绝；可用 `-control` 参数快速对照验证。

## 项目结构

```text
reloc-revived/
├── main.go              # 参数解析、服务启动与终端提示
├── attacker.go          # RSA 2048 密钥、畸形叶 / 对照叶生成
├── reloc.go             # Protobuf 帧解析与坐标改写
├── server.go            # 证书链缓存、CONNECT / 明文代理、MITM 与透明模式
├── clienthello.go       # TLS ClientHello 读取与 SNI 解析
├── settings.go          # 状态持久化与 /reloc-settings/save、/reloc-locations API
├── coord.go             # GCJ-02 / WGS-84 双向坐标转换
├── search.go            # /reloc-search 服务端搜索代理（高德 Web 服务 + OSM 回退）
├── auth.go              # Web/API 单密码认证、代理 Basic 认证、会话管理与限流
├── tls.go               # TLS 证书加载与自动热重载（HTTPS 代理 / HTTPS UI）
├── page.go              # 内嵌选点/登录页与统一 UI 路由
├── web/index.html       # 选点页面（高德/OSM 底图异步加载 + 多候选搜索 + 常用地址）
├── web/login.html       # 登录页面（零外链）
├── surge/               # Surge 分流模块与说明（reloc-revived.sgmodule / README.md）
├── *_test.go            # 单元、E2E 与可选差分测试
├── LICENSE              # AGPL-3.0
├── NOTICE.md            # 来源与署名说明
└── README.md
```

## 注意事项与限制

- **鉴权**：若需部署至公网，**务必**同时开启 `-proxy-auth`（代理认证）、`-only-reloc`（仅放行 5 个定位域名）、`-ui-token`（Web 认证）以及 TLS 证书（`-tls-cert`/`-tls-key`）；未开启上述选项时切勿直接暴露至公网，请配合 Tailscale / WireGuard 或防火墙白名单使用。
- **外网依赖**：选点页地图与搜索依赖 unpkg（Leaflet 1.9.4）、OpenStreetMap 与 Nominatim；不可达时仍可手动填写经纬度保存。
- **定位范围**：仅影响 Wi‑Fi / 基站网络定位，刷新时请确保飞行模式下 Wi‑Fi 与蓝牙均已关闭。

## 许可与致谢

- **CVE-2026-114015**：思路与公开 PoC 来自 [acheong08/CVE-2026-114015](https://github.com/acheong08/CVE-2026-114015)，`attacker.go` 为独立 Go 实现。
- **上游算法来源**：响应改写逻辑移植自 `Yu9191/wloc`（AGPL-3.0）。本项目整体按 **AGPL-3.0** 分发，详见 [LICENSE](LICENSE) 与 [NOTICE.md](NOTICE.md)。
- **参考资料**：[Apple iPadOS 17.7.12 安全公告](https://support.apple.com/en-us/150284)、[iOS/iPadOS 27.3.1 安全公告](https://support.apple.com/en-us/150281)、[Supernetworks writeup](https://www.supernetworks.org/pages/blog/never-a-boring-ssl)、[acheong08/apple-corelocation-experiments](https://github.com/acheong08/apple-corelocation-experiments)。
