# URnetwork 面板（urnetd）

## 多账号管理

在「账号」页管理多个 URnetwork 上游账号，面板仍使用原来的管理密码。第一次使用时，在默认账号旁点「登录」；已有配置直接沿用原凭据，不需要重新登录。

- 「添加账号」支持一次性授权码、账号密码、JWT 或 `.auth_state`。列表显示名称、网络、到期时间、续期方式和已绑定的入口。未过期仅表示本地有效期检查通过，出口可用性请看地区页的探测结果。
- 「地区」勾选国家并选择节点数，在「入口分配」分别指定账号，再保存。例如 Japan 使用默认账号，Japan-2 使用备用账号。所有账号共用原有的 8 个订阅名额。更换账号只重建变更的入口，保留国家、序号、端口和现有订阅地址。不同上游账号仍可能分配到相同的出口 IP。
- 「设为主入口」只切换仪表盘和单节点使用的账号（默认端口 9999）。运行时切换会短暂断开主入口，进程启动失败会尝试恢复原账号；主入口已停止时切换后仍需手动启动。添加、改名、关闭续期不会重启入口。更新凭据会重新加载使用该凭据的入口。
- 仅勾选保存密码的账号会自动续期，每 6 小时检查一次，在剩余约 5 天时尝试。登录密码明文保存在服务器本地配置中，随时可以点「关闭续期」清除。改用授权码、JWT 或不保存密码登录也会清除旧的续期信息。
- 主入口或订阅使用中的账号不能删除，请先解除绑定。默认账号保留以兼容旧配置。备份时保留整个配置目录，包含 `urnetd.json`、`subscriptions.json`、`accounts/<id>/auth_state` 及原来的 `URNET_AUTH_STATE` 文件；这些内容必须保密。命令行 `urnetd token` 和旧登录 API 始终操作默认账号。

## 多国家订阅分支

本分支 `feat/multi-country-subscriptions` 增加了独立于原有单国家入口的多国家订阅。

在「地区」页面现有的两列地区列表中直接勾选国家，并为已选国家设置入口数量；点击「保存选择并启动」后，订阅包含保存的真实入口。不再重复显示一套国家选择框；搜索和状态刷新会保留尚未保存的勾选，最多 8 个国家、总共 8 个入口。

在下方选择复制格式，点击「复制全部已启动节点」即可一次复制所有运行中且未切换的国家，一行一个，无需逐个复制或先获取列表。HTTPS 隧道模式导出 `trojan://`，直连模式导出 `socks5://`；Quantumult X 可选择原生配置，或使用 QX 订阅链接。浏览器不允许自动复制时，会显示可手动复制的文本框。节点包含凭据；批量复制是当前节点的快照，需要自动更新请使用订阅。

每个国家可以运行 1–8 个真实 socksproxy 会话，总入口数最多 8 个；同一国家的入口使用独立端口和独立上游会话，但 URnetwork 可能给它们分配相同或变化的出口 IP，因此不能保证每个入口都是不同 IP。上游出口会动态变化，面板启动后立即探测，之后默认每天探测一次，最多保留 4 个近期 IP 样本并按最近探测延迟排序。这些样本只是同一逻辑节点的观测记录，不是可分别连接的独立节点。地区页还可以对每个真实入口执行质量检测和约 1 MB 测速，显示出口 IP、国家匹配、住宅属性、风险分、延迟、速度、检测时间和透明排名；未检测、未运行或检测失败的入口不会被伪装成高质量节点。需要临时加快出口探测时可设置 URNET_EXIT_PROBE_INTERVAL，质量巡检可设置 URNET_QUALITY_PROBE_INTERVAL，例如 2h，最小间隔为 1 分钟。

如果导入时报「不支持的代理协议：trojan」，先确认目标应用和导入位置是否接受 Trojan WebSocket TLS：QX 的节点编辑使用原生配置，Clash Verge 使用 Clash 订阅链接。改变导出文字格式不会改变底层协议，不能把 `trojan://` 改为 `socks5://`。如果目标应用确实不支持 Trojan，需要另行实现它支持的隧道协议，或选择 SOCKS5 直连并提供客户端可达的节点端口（公网、局域网或 VPN）；仅有 HTTPS 面板入口无法直连 SOCKS5。

### 无公网 IP：HTTPS 隧道模式

新版增加 Trojan over WebSocket TLS 入口，Quantumult X 和 Clash/mihomo 可通过面板的 HTTPS 域名连接所选国家。客户端不需要连接服务器的 `10000–10007` 端口；这些 SOCKS5 端口只需服务器内部可达。

1. 构建并部署本分支新版 `urnetd`，保留原有配置、凭据和 `socksproxy`，设置面板密码。
2. 将 HTTPS 域名通过反向代理或现有 Tunnel 转发至面板端口。`/proxy/ws/` 路径必须支持 WebSocket Upgrade，不应被缓存、登录跳转或交互式验证拦截。TLS 在反向代理处终止，客户端证书验证默认开启。
3. 在「地区」页面的两列列表中勾选国家并保存，连接方式选择「HTTPS 隧道」，订阅服务地址填写 `https://面板域名`。
4. 复制新生成的 Clash 或 QX 订阅链接，替换客户端旧订阅并更新。旧的 SOCKS5 订阅不会自动变成隧道节点。

隧道订阅地址示例：`/sub/<令牌>.conf?transport=wss&base=https%3A%2F%2Fpanel.example.com`，Clash 使用 `.yaml`。每个国家有独立 WebSocket 路径及派生密码；修改面板密码后需要更新订阅。只支持 TCP，UDP 保持关闭。可以设置 `URNET_BIND_HOST=127.0.0.1` 限制内部 SOCKS5 监听，面板与 SOCKS5 必须位于相同网络命名空间；容器部署时将反向代理接到面板所在容器即可。

本地验证覆盖 Trojan 鉴权、分片头部、TLS WebSocket 数据往返和 mihomo 独立客户端互通。真实 URnetwork 出口、生产 Tunnel 和手机 QX 仍需部署后验收；连接中断后由客户端重新建连。

### SOCKS5 直连模式

1. 登录面板并完成 URnetwork 授权，进入「地区」页面。
2. 在两列列表中勾选国家，给每个国家选择 1–8 个入口数量，再点击「保存选择并启动」。总数最多 8 个。每个入口启动独立的 socksproxy 进程，端口从 10000 开始分配；增加、删除或调整国家顺序不会改变保留入口的端口。原有单国家入口仍使用 9999。
3. 填写客户端能访问的「节点地址」和「订阅服务地址」。节点地址不带端口；订阅服务地址示例：`https://panel.example.com` 或 `http://[2001:db8::1]:8877`。IPv6 节点地址填写 `2001:db8::1`，不加方括号。手机访问时请使用服务器或局域网地址。
4. Clash Verge：复制 Clash 链接到订阅页面导入 URL，或点击「导入本机 Clash Verge」。配置内的 `URnetwork` 选择组保留手动选国家作为默认顺序，并额外提供 `URnetwork-自动优选` 子组。需要自动选择时，在客户端切到该子组；mihomo/Clash Verge 每天最多测一次，仅在客户端实际使用该组时巡检。规则仍为 `MATCH,URnetwork`，也可以在客户端自行分流。
5. Quantumult X：设置 → 节点 → 引用，添加 Quantumult X 链接。返回的是原生 SOCKS5 节点资源，不需要资源解析器；分流规则继续使用自己的 QX 配置。
6. 保存后查看每个国家的进程状态、出口探测结果与错误；启动为异步操作，服务器出口已验证也不代表手机能够连接节点端口。国家增删后在客户端更新订阅。

如果直连模式在 Quantumult X 能导入订阅，但全部测速显示 ×，先检查「节点直连地址」。该地址必须能让手机直连各国家的 TCP 端口，不能直接使用经过 Cloudflare 橙云或普通 Tunnel 的面板域名。面板可以继续使用 HTTPS；节点使用服务器公网 IP、仅 DNS 的独立域名或 VPN 地址，填写后点击「保存节点地址」，再在 QX 更新订阅。此按钮保存到服务器的对外地址配置，同时影响单节点链接；若设置了 `URNET_PUBLIC_HOST` 环境变量，需要修改该变量才能覆盖其值。Docker 必须发布对应端口，宿主机防火墙和云安全组也需要允许连接。IPv6 入口要求手机网络能够访问 IPv6。QX 测试的是网页响应性，× 本身不等于带宽为零。没有可达的节点端口时，请使用上面的 HTTPS 隧道模式。

两个订阅使用同一组国家，格式分别为：

```text
/sub/<令牌>.yaml?host=<节点地址>  # Clash Verge / mihomo
/sub/<令牌>.conf?host=<节点地址>  # Quantumult X 节点资源
```

国家和端口保存在配置目录的 `subscriptions.json`，重启后恢复。设置面板密码后才能拉取订阅；改密码会使旧订阅链接失效。订阅 GET 请求只生成配置，不启动进程。删除全部国家会停止订阅进程；为兼容旧链接，此时 Clash URL 回退到原有单节点订阅，QX URL 提示尚未选择国家。

部署要求与限制：

- 面板和各国家端口需要能从客户端到达。支持 IPv6 节点地址；要让代理监听 IPv6，可设置 `URNET_BIND_HOST=::`，面板设置 `URNETD_LISTEN=[::]:8877`。IPv4 双栈行为依赖操作系统，IPv4-only 客户端仍需中转或 VPN。
- SOCKS5 直连模式中，订阅网页的 HTTPS/CDN 只解决订阅下载，不会转发 SOCKS5 节点流量。普通 SOCKS5 用户名密码不提供传输加密，远程使用请放在 WireGuard 等安全网络内，或改用 HTTPS 隧道模式。可以用 `URNET_BIND_HOST` 绑定 VPN 地址。
- 新的多国家订阅默认关闭 UDP 宣告；当前没有完成 UDP 端到端验证。TCP 网页代理与 UDP 应分别验收。
- 同一 URnetwork 账号运行多个实例可能遇到 `429` 限流，国家也可能没有可用出口；每个入口增加一个进程及其内存开销。国家名称是上游选择条件，不保证固定 IP 或持续可用。
- URnetwork-自动优选 只比较订阅中的真实国家 SOCKS/Trojan 入口可用性，不把动态出口 IP 历史伪装成固定节点，也不重启或重绑上游。客户端探测间隔为 24 小时、延迟容差 100ms、单次超时 6 秒，并启用 lazy 巡检；切到子组之前，父选择组默认仍按国家手动选择。
- 质量巡检在服务端每天最多串行检测一次每个已运行入口，只复用现有代理进程，不重启或重绑端口；失败会清除旧的成功结果。Clash/mihomo 的 URnetwork-自动优选 仍是客户端的连接可用性选择组，切换到该组后按 24 小时间隔检查；它不会把动态历史 IP 伪装成固定节点。
- 本分支测试覆盖订阅格式、IPv6、令牌与密码轮换、端口稳定性、配置恢复和本地测试子进程的独立启停。2026-11-16 已运行新版面板获取两国 IPv6 订阅，并通过 Clash Verge 所带 mihomo 的 `-t` 配置校验；Windows amd64、Linux amd64/arm64 构建通过。真实 URnetwork 出口及 Clash Verge / Quantumult X 客户端导入仍需用实际账号与设备验收。

从本分支构建面板需要 Go 1.27.3 或更高版本：

```sh
go test ./...
go build -o urnetd .
```

将编译后的面板与上游对应操作系统和架构的 `socksproxy` 放在同一目录。上游 Release 中的 `urnetd` 不包含本分支新增功能。

把 [URnetwork](https://ur.io/) 的去中心化出口桥接成本地 SOCKS5，并给你一个网页面板来切换地区、生成节点、导入 Shadowrocket。

![工作流](docs/img/flow.png)

> 一个本地入口，背后是几万个随机出口；分流规则仍然在你自己的客户端里配。

## 下载

安装包在 [Releases](https://github.com/jiema123/URnetworkProxy/releases/latest) 里（不放进 git 历史，避免仓库被几十 MB 的二进制撑大）：

| 平台 | 文件 |
| --- | --- |
| macOS（Intel + Apple Silicon 通用） | `urnetd-x.y.z.dmg` |
| Linux amd64 | `urnetd-linux-amd64.tar.gz` |
| Linux arm64 | `urnetd-linux-arm64.tar.gz` |
| Windows x64 | `urnetd-windows-amd64.zip` |

---

## 为什么需要它

URnetwork 是 P2P 网络：出口是你家宽带上的**真人设备**，地址随机、随时变化，
所以它给不出「节点列表」——你没法把 `IP:端口 + 密码` 填进 Shadowrocket / Clash / sing-box。

可行做法只有一个：在本机跑一个桥接进程，让它**对外只暴露一个 SOCKS5 端口**，
出口由平台按你选的地区实时分配。这个面板就是管这个桥接进程的。

| 常见误解 | 实际情况 |
| --- | --- |
| 面板里是一堆可选节点 | 只是一个入口 + 一个地区条件 |
| 切换地区 = 换个节点 | 是重启桥接进程，让平台重新挑出口 |
| 换 IP 要改配置 | 每次建连都可能是新出口，端口和账号不变 |

## 架构

![架构](docs/img/arch.png)

- **出口层**：URnetwork 平台按地区挑出真实设备做出口，随机且会变
- **桥接层**：`socksproxy` 子进程（官方 `urnetwork/proxy` 的 socks 实现），负责把 SOCKS5 流量送进 P2P 网络
- **客户端层**：Shadowrocket / Clash 把本机端口当成普通 SOCKS5 节点用，分流规则在这里配

面板（`urnetd`）本身不转发流量，它只做四件事：管进程、切地区、探真实出口、发节点。

## 功能

- **网页面板**：点地区即切换，失败自动回滚到上一个地区
- **真实出口探测**：内置极简 SOCKS5 客户端（RFC1929），走代理查 `ipinfo.io`，显示出口 IP / 城市 / 耗时
- **动态出口样本**：每个逻辑地区节点定时重新探测，面板保留最多 4 个近期不同出口 IP，并按探测延迟排序；可在仪表盘选择显示 1–4 个。测量的是经代理访问探测服务的响应耗时。它们是实际观测样本，不是可固定绑定的独立节点；上游分配变化时 IP 也会变化。
- **节点分发**：生成节点 URI 和二维码；macOS 上可以把节点一键推进 Shadowrocket，也可以推进 Clash Verge / FlClash（走订阅地址）
- **授权码登录**：App 里点一下 Copy Auth Code，粘到面板就换到新凭据，不用找密码、不用拷文件
- **面板密码**：加盐 SHA-256 ×10 万轮存储，会话用 HMAC 签名，改密码即让旧会话失效
- **开机自启**：macOS 用 LaunchAgent，Linux 用 systemd user unit，一个命令装/卸
- **真·单文件**：Go 标准库 + 一个纯 Go 二维码库，前端内嵌，无打包步骤；macOS 出通用二进制（Intel + Apple Silicon）

## 快速开始

### macOS（dmg）

1. 从 [Releases](https://github.com/jiema123/URnetworkProxy/releases/latest) 下载 `urnetd-x.y.z.dmg`，把 **URnetwork Console.app** 拖进「应用程序」
2. 首次打开要绕过 Gatekeeper（无 Apple 开发者签名）：右键 app →「打开」→ 再点「打开」
3. 它会起服务并打开浏览器（默认 `http://127.0.0.1:8877`），**第一次会引导你设一个面板密码**
4. 到面板里粘授权码、选地区、扫码导入节点

app 是纯后台服务（`LSUIElement`），没有 Dock 图标也没有菜单栏图标。想再打开面板：

- 双击 dmg 里的 **打开控制台.command**
- 或者浏览器收藏 `http://127.0.0.1:8877`
- 或者再双击一次 app —— 检测到已在运行会直接打开面板

### Linux（tar.gz）

从 [Releases](https://github.com/jiema123/URnetworkProxy/releases/latest) 下载对应架构的包：

```bash
sudo mkdir -p /opt/urnetd
sudo tar -xzf urnetd-linux-arm64.tar.gz -C /opt/urnetd
sudo chmod +x /opt/urnetd/urnetd /opt/urnetd/socksproxy

/opt/urnetd/urnetd              # 前台跑，默认 http://127.0.0.1:8877
/opt/urnetd/urnetd install      # 装 systemd user unit 并立即启动
```

服务器场景（面板要监听对外地址时）必须先设密码，因为网页端不能自助设置：

```bash
/opt/urnetd/urnetd set-password '你的密码'
URNETD_LISTEN=0.0.0.0:8877 /opt/urnetd/urnetd
sudo loginctl enable-linger $USER   # 没登录会话也让服务常驻
```

### Windows（zip）

1. 解压到任意目录（例如 `D:\urnetd`），**两个 exe 必须放在同一个文件夹**
2. 双击 `1-start.bat`（或直接双击 `urnetd.exe`）；出现 SmartScreen 提示就点「更多信息 → 仍要运行」
3. 它会起服务并打开浏览器（`http://127.0.0.1:8877`），第一次会让你设面板密码
4. 拿授权码粘到面板「账号 → 登录 / 更新凭据」里

包里还带了几个小工具（都是双击即用）：

| 文件 | 作用 |
| --- | --- |
| `1-start.bat` | 启动服务并打开面板，先帮你检查两个 exe 在不在 |
| `2-fix-path.bat` | 两个 exe 放散了？双击它自动找回 `socksproxy.exe` 并放到一起 |
| `3-install-autostart.bat` | 写注册表 Run 项，登录后自动启动 |
| `4-uninstall-autostart.bat` | 移除自启 |
| `5-diagnose.bat` | 出问题时双击：打印目录、端口占用和启动日志 |

命令行等价写法：`urnetd.exe install` / `urnetd.exe uninstall`。
`urnetd` 会按「同目录 → app 包 Resources → PATH」的顺序找 `socksproxy.exe`，
也可以用 `URNET_BIN` 指定绝对路径。

Windows 上没有 Shadowrocket，用 Clash Verge / FlClash，面板里点对应按钮就能导入。

### 从源码构建

```bash
go build -o urnetd .          # 需要 Go 1.27+
./urnetd
```

三个平台都是纯 Go，交叉编译即可：

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o urnetd.exe .
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -o urnetd .
```

打包（产物在 `dist/`、`linux/`）：

```bash
./package-macos.sh     # 出 .app + dmg，两个二进制都是 arm64+x86_64
./package-linux.sh     # 出 amd64 / arm64 tar.gz
./package-windows.sh   # 出 windows-amd64 zip
./release.sh 1.1.0     # 打包三平台 + 打 tag + 发 Release
```

## 第一次用：拿授权码

面板要的是 URnetwork 的凭据（JWT），它不是密码，只能由官方登录签发。
最省事的做法是拿一次性授权码换：

![授权码位置](help/authcode.png)

1. 浏览器打开 <https://ur.io/> 登录（Google 账号即可）；还没账号先注册，注册时填推荐码 `N60F3M`（双方有奖励）
2. 点右上角头像，展开账户面板
3. 拉到 **ACCOUNT TOOLS**，点 **Copy Auth Code**（码 1 分钟内有效、只能用一次）
4. 回面板「账号」页选择登录、更新凭据或添加账号，粘贴授权码并在 60 秒内提交

也可以换别的路：

```bash
urnetd token code            # 粘贴授权码
urnetd token login 账号 密码  # 账号有密码时（走官方 /auth/login-with-password）
urnetd token import 文件      # 从别的机器拷 .auth_state 过来
urnetd token                 # 看还剩几天
```

## macOS 上「代理起不来」的排查

面板能打开、但节点一直是「未运行」或启动超时，九成是**系统不让读 URnetwork App 的凭据文件**。
跨 App 容器的读操作会被 macOS 拦住，`open()` 直接卡住 —— 所以进程不报错，只是一直没动静。

判断方法：设置页「凭据文件」那一栏显示的路径如果是
`~/Library/Containers/network.ur/.../.auth_state`，且代理起不来，那就是这个原因。

两种解法，任选一种：

1. **把凭据拷一份出来**（最快）
   - Finder 里 `Cmd+Shift+G`，粘贴
     `~/Library/Containers/network.ur/Data/Documents/network_spaces/ur.network/main/.by/`
   - 把 `.auth_state` 复制到
     `~/Library/Application Support/urnetd/auth_state`
   - 重启 App，设置页那栏会变成这个新路径，代理就能起来了
2. **给完全磁盘访问**：系统设置 → 隐私与安全性 → 完全磁盘访问，把 URnetwork Console 加进去并勾选

只要 `~/Library/Application Support/urnetd/auth_state` 存在，App 就优先用它，
以后哪怕 URnetwork App 重装、容器权限变来变去都不受影响。

## 出口选择

- **最佳可用**：不指定国家，把选择权交回网络 —— 由它挑当前最好用的出口。面板「快速切换出口」和「地区」页都有这个入口。
- **指定国家**：点哪个国家就从哪个国家出，实时显示该国家的在线出口数。
- 切换失败会自动回滚到原来的地区，面板上会写出失败原因。

> 「最佳可用」需要 1.1.5 及以后的打包版（内置的 socksproxy 加了 `--best-available`）。
> 用自己编译的老 socksproxy 时，这个选项会自动隐藏。

## 和官方 App 的功能对照

官方 iOS App 里有几个开关，能不能搬过来取决于 `socksproxy` 这个命令行客户端支持到哪：

| App 里的功能 | 面板 | 说明 |
| --- | --- | --- |
| 最佳可用提供商 | ✅ 已支持 | 走协议的 `ProviderSpec.best_available` |
| 连接 / 断开 | ✅ 已有 | 仪表盘上的圆形启停按钮 |
| 地区切换 | ✅ 已有 | 还能看到每个国家的在线出口数 |
| 固定 IP | ⚠️ 部分 | 协议里是「钉住某个 provider」，CLI 有 `--provider-id`，但没有 provider 列表；钉住后对方下线就断 |
| 强匿名化 | ❌ 做不了 | 需要多跳 / 匿名路由，当前客户端没实现 |
| 后量子加密 | ❌ 做不了 | 同上，握手层没编译进这个 CLI |
| 连接选项（自动 / 网页 / 流媒体） | ❌ 做不了 | 那是 App 端的流量调度，CLI 没有对应能力 |
| Provide 模式（把自己的带宽贡献出去） | ❌ 做不了 | CLI 只做出口，不做提供者 |
| 客户端统计（上下行字节） | ⏳ 可以加 | 要在数据通路上加计数，收益一般，先没做 |

## 面板长什么样

左侧栏切换四个视图：仪表盘 / 地区 / 节点 / 设置，右下角还有个可拖拽的 Volt 悬浮球。

### 仪表盘

![仪表盘](docs/img/panel.png)

一张状态大卡（当前地区、真实出口 IP、运行时长、端口/PID，右侧圆钮一键启停）+
探测耗时 + 凭据剩余天数与进度条 + 快速切换出口 + 本地入口 + 实时日志。

### 地区

![地区](docs/img/panel-regions.png)

勾选国家、选择数量、逐入口分配账号并保存。单节点出口在仪表盘切换。

### 节点

![节点](docs/img/panel-node.png)

支持选择地址、复制 URI、导入客户端和扫码。凭据操作和授权码说明已移到「账号」页。

点「导入 Shadowrocket」之后，节点会直接出现在小火箭里（SOCKS5 / UDP）：

![Shadowrocket 里导入后的节点](docs/img/shadowrocket.png)

分流规则在小火箭的「配置」里配 —— 哪些域名 / IP 走这个节点、哪些直连，都由它决定，
本工具只负责把出口稳定地挂在一个本地 SOCKS5 端口上。

### 用 Clash / mihomo（含 Clash Verge、FlClash）

- **Clash Verge / FlClash**：面板点「导入 Clash Verge」或「导入 FlClash」，会通过
  `clash://install-config` / `flclash://install-config` 深链把一个订阅加进去并切换为当前配置。
  原来那份配置不会被删，之后可以在客户端里切回去。弹窗里点确认即可。
- **其他客户端**（mihomo / sing-box / openclash 等）：把订阅地址填进去就行。地址在点导入按钮失败时会显示，
  也可以自己拼：`http://127.0.0.1:8877/sub/<token>.yaml?host=<对外地址>`。
  token 由面板密码派生（改密码即失效），所以订阅地址不需要也不带登录态。
- 订阅里只有一个 `socks5` 节点 + 一个 `select` 组，**不含规则**：分流仍然在客户端里配。
- 订阅名来自响应头里的文件名，会是 `URnetwork-<地区>.yaml`。

> 生成的配置故意不写 `mixed-port` 之类端口字段，避免和客户端自己的端口设置打架。
> 已用 `verge-mihomo -t` 校验过可以正常加载。

## 命令行

```
urnetd                          前台运行（默认 127.0.0.1:8877）
urnetd app-start                同上，供 launchd / systemd 调用
urnetd install | uninstall      装/卸开机自启
urnetd set-password [密码]      设/改面板密码，不带参数则随机生成
urnetd token [status]           看凭据有效期、网络名、指纹
urnetd token show               打印完整 JWT
urnetd token import <文件|->     导入 JWT 或 .auth_state
urnetd token code <授权码|->     用一次性授权码换凭据
urnetd token login <账号> <密码|->  用账号密码换凭据
```

## HTTP API

面板全部功能都是这套接口，方便自己接脚本。除 `/login`、`/setup`、`/api/login*` 外都需要登录会话。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET / POST | `/api/accounts` | 获取账号列表，或提交 `action`（create、rename、update、primary、forget、delete）和账号 `id`。修改默认账号需显式附加 `?default=1`。 |
| GET / POST | `/api/subscriptions` | 按入口分配账号：`{"nodes":[{"country":"Japan","count":2,"accountIds":["","第二个账号的 ID"]}]}`。空 ID 为默认账号，省略数组保留旧绑定。 |
| GET | `/api/state` | 运行状态、出口、凭据天数、可用地址 |
| GET | `/api/regions` | 地区列表（`?refresh=1` 强制刷新） |
| POST | `/api/switch` | `{"country":"Germany"}` 切换地区 |
| POST | `/api/start` `/api/stop` | 启停桥接进程 |
| GET | `/api/node?host=` | 节点 URI |
| GET | `/api/qr?host=` | 节点二维码 PNG |
| POST | `/api/push?host=` | 把节点推给本机客户端（macOS，Shadowrocket） |
| POST | `/api/push-clash?host=` | 把订阅推给 Clash Verge（macOS，走 `clash://` 深链） |
| POST | `/api/push-flclash?host=` | 把订阅推给 FlClash（macOS，走 `flclash://` 深链） |
| GET | `/sub/<token>.yaml?host=` | Clash 订阅（令牌鉴权，不需要登录态） |
| GET | `/api/logs?tail=` | 最近日志 |
| GET/POST | `/api/host` | 读写对外地址（`auto` = 自动查公网 IP） |
| GET/POST | `/api/token` | 看/写 JWT |
| POST | `/api/auth-code` | `{"code":"..."}` 授权码登录 |
| POST | `/api/login-cred` | `{"userAuth","password","remember"}` 账号登录 |
| POST | `/api/shutdown` | 停服务并退出 |

## 配置与环境变量

配置文件：macOS `~/Library/Application Support/urnetd/urnetd.json`，
Linux `~/.config/urnetd/urnetd.json`（0600，含密码哈希）。

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `URNETD_LISTEN` | `127.0.0.1:8877` | 面板监听地址 |
| `URNET_PORT` | `9999` | 代理端口 |
| `URNET_BIN` | 包内 `Resources/socksproxy` | 桥接程序路径 |
| `URNET_AUTH_STATE` | 见平台默认 | 凭据文件路径 |
| `URNET_SOCKS_USER` / `URNET_SOCKS_PASS` | `urnet` / 首次运行随机生成 | SOCKS5 账号密码；改它等于换节点凭据，要重新扫码 |
| `URNET_PUBLIC_HOST` | 空 | 节点对外地址，`auto` 自动查公网 IP |
| `URNETD_PASSWORD` | 空 | 启动时直接写入面板密码（适合自动化部署） |
| `URNET_API_URL` | `https://api.bringyour.com` | 官方 API |
| `URNET_HELP_IMG` | 空 | 替换面板里那张授权码示意图 |

## 安全说明

- 面板默认**只监听 127.0.0.1**，局域网访问不到；改监听地址前请先设密码
- 面板密码不明文存储，只存盐和哈希；会话是无状态 HMAC，改密码立即失效
- **SOCKS5 的账号密码是明文协议**。代理端口默认监听 `0.0.0.0`（方便手机连），
  密码首次运行随机生成并存在本地配置里；但仍不要把这个端口直接暴露到公网，
  远程使用建议只开面板，或用 SSH 隧道 / WireGuard 转发 9999
- 凭据文件等价于账号权限，权限位 0600，别提交到仓库、别贴进聊天工具

## 已知限制

- 凭据约 30 天过期。有账号密码可以自动续期，否则到期重新拿一次授权码
- 同一账号并发多个桥接实例时，平台可能限流（429），建议只跑一个
- 依赖官方未公开文档的接口，平台侧改动可能让某些功能失效
- Windows 版没有「导入 Shadowrocket」（苹果独占），也没有按进程组优雅退出；
  开机自启用的是注册表 Run 项，不是服务，注销后不运行

## 致谢

- [urnetwork/proxy](https://github.com/urnetwork/proxy) — SOCKS5 桥接实现
- [skip2/go-qrcode](https://github.com/skip2/go-qrcode) — 纯 Go 二维码

## 许可

MIT
