# cipherlane 迁移记录：Node → Rust 单一实现（已完成，v1.0.0）

## 最终状态

- **产品与测试是同一套 Rust 实现**，三个 binary + 五个测试目标：
  - `cipherlane` —— 中继服务器（房间/在线/邀请/长轮询/背压/续传/托盘端点），网页前端经
    `include_bytes!` 编译期内嵌，单文件即全部功能
  - `cipherlane-cli` —— 命令行（devices / send / send-text / recv / listen、定向直发、
    指纹校验、批量与目录递归、断点续传、协议 v2 AAD + v1 回退、控制字符净化）
  - `cipherlane-tray` —— 系统托盘（仅 Linux：ksni 0.3 + 纯 Rust zbus，无 libdbus 依赖）
  - `cipherlane-rs/tests/{crypto,protocol,cli,browser,consistency}.rs` —— 全部测试套件，
    由 `cargo test` 运行（浏览器套件用 Rust CDP 客户端驱动真实无头 Chrome）
- **浏览器端保持原生 JS 不动**：非安全上下文（明文 http 局域网）没有 `crypto.subtle`，
  纯 JS AES-256-GCM / SHA-256 / X25519 是产品必需能力，无法用 Rust 替代（WASM 会引入
  构建链与更大资产）。Rust 承担服务器/CLI/托盘 + 全部测试。
- **Node 彻底移除**：Node 版实现、Node 单文件可执行打包链、Node 测试运行器与旧的
  `test/*.mjs` 套件全部删除。仓库级零 Node：构建、运行、测试都只需要 Rust 工具链。
  浏览器前端 JS 由 Rust 测试通过 CDP 驱动 Chrome 验证。
- **三平台产物全部 Rust 原生构建**：
  - Linux：`cipherlane_<v>_amd64.deb` —— musl 静态 server + tray + cli，systemd 单元、
    桌面入口、托盘自启
  - Windows：`cipherlane_<v>_windows_x64.zip` —— `cipherlane.exe` + `cipherlane-cli.exe`，
    静态 CRT，无 VC++ 运行库依赖
  - macOS：`cipherlane_<v>_macos_universal.tar.gz` —— `lipo` 合并 x86_64 + arm64 的
    server/cli，附 `cipherlane.command` 启动器
- **版本号唯一来源** = `cipherlane-rs/Cargo.toml`；README（中/英）版本徽章与之一致，
  由 Rust 测试 `consistency` 强制校验（同时校验 `include_bytes!` ↔ `public/`、三个 bin
  源文件、五个测试目标存在，以及产品/构建/CI/文档命令块的零 Node 守卫）。
- **CI/发布**：CI = Rust 三 bin 构建 + `cargo test --release`（全量含浏览器/一致性）
  + musl 协议平价 + deb 打包冒烟；Release = 打 `v*` 标签后三平台原生构建并 `gh release`
  发布产物与统一 SHA256SUMS。

## 测试（v1.0 最终）

| 目标 | 覆盖 |
| --- | --- |
| `crypto` | 原 aesgcm/sha256/x25519/qrcode/avatar 五套迁移：FIPS/RFC 标准向量、随机交叉、AAD 与篡改/错位拒绝 |
| `protocol` | 原 protocol 26 组：在线/邀请/接受拒绝/上限/并发/ack 凭证/ETag/Host 门/413/配额/update/面板/SIGTERM 等，只测 Rust 服务器二进制 |
| `cli` | 原 CLI 11 组：devices / 直发 / 批量 / 续传 / v2 AAD 与 v1 回退 / listen+verify / 控制字符净化，真实子进程 |
| `browser` | 原 browser 19 组：Rust CDP 客户端驱动真实无头 Chrome，双页收发、错误路径、Worker 池、FSA 续传等 |
| `consistency` | 版本徽章 ↔ Cargo.toml、`include_bytes!` ↔ public/、bin/测试目标存在、零 Node 守卫 |

统一入口：

```bash
cargo build --release --manifest-path cipherlane-rs/Cargo.toml
cargo test  --release --manifest-path cipherlane-rs/Cargo.toml                    # 全部
cargo test  --release --manifest-path cipherlane-rs/Cargo.toml --test protocol    # 单个
```

迁移期曾用双实现平价（`CIPHERLANE_TEST_SERVER` / `CL_SERVER_BIN`）作为验收手段；
v1.0.0 起 Node 实现删除，测试只针对 Rust 二进制运行，平价钩子退化为“指定被测二进制”
的测试参数（`CIPHERLANE_SERVER_BIN` / `CIPHERLANE_CLI_BIN`，CI 用 musl 产物跑 protocol）。

## 迁移原则（已兑现）

- 浏览器端 JS 保持不动，纯 JS 加密路径继续由真实浏览器（Rust 测试驱动）覆盖。
- 线协议逐字节兼容：协议 v2（AAD = `cipherlane/chunk/v2|<room>|<index>`）+ v1 回退；
  `X-Chunk-Seq` 幂等重投；`X-Resume` 可续传语义不变。
- 测试覆盖强度不降：旧 `.mjs` 的断言点逐项迁移，标准向量与负向用例全部保留。

## 阶段记录

- **P0 工具链（完成）**：Rust stable + musl target；无 cc 环境的兜底方案已记录备查。
- **P1 服务器核心（2026-10-19 完成）**：全协议端点移植（presence / devices / offers 长轮询 /
  rooms / chunk 经典+可续传 / done / progress / ack 凭证 / version / shutdown 令牌双闸 /
  update / adopt）+ 静态资源编译期内嵌；断连检测用 `/proc/net/tcp` 轮询等价旧实现的
  `res.on('close')` 配额释放语义。
- **P2/P3（2026-10-19 完成）**：musl 静态 server/tray 进入 deb（deb 31MB → ≈1.3MB）；
  桌面集成 + 双主题图标 + 托盘自启；ksni 真·托盘（GNOME 需 AppIndicator 扩展）。
- **P4（2026-10-20 完成）**：CLI 全量 Rust 化（rustcrypto：aes-gcm / x25519-dalek / sha2，
  qrcodegen 生成二维码），与浏览器逐字节互通由既有 x25519/aesgcm 向量与真实浏览器
  互操作场景锁定。
- **测试 Rust 化（2026-10-20 完成）**：五套测试全部迁为 `cargo test` 目标，CDP 客户端
  用 `tungstenite` 直连 Chrome DevTools，不再有 Node 测试运行器。
- **v1.0.0 收尾（2026-10-20）**：删除 Node 实现、单文件可执行打包链、旧 `.mjs` 套件与
  Node 一致性脚本；`build/package.sh` 按宿主平台原生构建；新增 `release.yml`
  （三平台原生构建 + `gh release`）；README（中/英）与本文档同步为零 Node 的 Rust 单实现。

## 依赖面

- 服务器：`tiny_http`（**vendor 补丁版**，见 `vendor/tiny_http/PATCHES.md`）+ `serde_json`
  + `rand` + `base64` + `if-addrs`（+ `sha2` 用于 ETag，`rustls`/`webpki-roots` 用于
  https 更新源，`libc` 用于 unix 信号，后两者按 target 隔离）
- 托盘：`ksni`（zbus，纯 Rust，仅 Linux target）
- CLI：`sha2` / `aes-gcm` / `x25519-dalek` / `qrcodegen` / `rand` / `base64`
- 测试（dev-dependencies）：`tungstenite`（CDP over WebSocket）
- 服务器仍保持零知识：不引入任何需要接触明文/密钥的服务端加密库，CLI 的密码学依赖
  只在客户端二进制中。

## 已知边界 / 未在本机验证项

- 托盘仅 Linux（StatusNotifierItem / AppIndicator）；Windows/macOS 为终端运行 server/cli，
  无托盘。
- `browser` 测试需要 Chrome/Chromium：CI 的 ubuntu-latest 自带 google-chrome；本机缺失时
  测试内部打印跳过并以成功返回（与旧套件语义一致）；CI 设 `CIPHERLANE_REQUIRE_CHROME=1`
  把"无 Chrome"升级为失败，防止前端覆盖静默清零。
- Windows 构建在本机无法验证（需 Windows 环境）：由 CI 的 `windows-latest` 原生构建；
  静态 CRT 目标为 Windows 10/11 x64。
- macOS universal 构建在本机无法验证（需 macOS + Xcode CLT 的 `lipo`）：由 CI 的
  `macos-latest` 原生构建；未签名/未公证，首次运行需右键打开。
- 线协议兼容：v1.0 与 v0.5.x 线协议一致；v0.5.0+ 发送端与 v0.4.x 接收端不兼容
  （协议 v2 升级），两端需同时升级。

## v1.0 加固收口（2026-10-20，review 后全面优化）

Rust 化 review 发现的三类缺口全部修复：

- **连接层**：`tiny_http` 改为 vendor 补丁版（`vendor/tiny_http/`，`[patch.crates-io]`
  接入，差异见其 `PATCHES.md`）——请求头 16KiB 预算、每连接 60s 读/写超时（上游
  client.rs 本就内置 TimedOut→408 断连，只是从未有人设超时）、并发连接上限 256。
  旧 JS 运行时的默认防护（maxHeaderSize/headersTimeout 等）就此补齐，slowloris 面关闭。
- **优雅停机**：SIGTERM/SIGINT 由 `pthread_sigmask`+`sigwait` 专职线程消费——打印文案、
  停止向 worker 派发（unblock×WORKERS）、在途请求最多 250ms 排干（对齐旧版
  closeAllConnections 时点）、exit 0；`/api/shutdown` 走同一条排干路径（不再裸 exit）。
- **故障隔离**：worker 以 `catch_unwind` 包住 handler（单请求 panic 只丢该连接）；
  全部锁改为毒化恢复（`PoisonError::into_inner`），杜绝"一锁毒化级联团灭全部 worker"；
  `/api/update` 单飞等待 30s 有界 + panic 安全复位（Drop guard）。
- **`/api/update` 补 https**：引入 `rustls`（ring 后端，纯 Rust TLS）+ `webpki-roots`，
  支持 https、≤3 次 30x 重定向、chunked/Content-Length 双解码、响应上限 64KiB、
  URL 字符白名单（防 CRLF 注入上游请求行）。
- **并发窗口收口**：DEVICES_MAX / 建房双闸 / 全局与 per-IP 字节配额三处 check-then-act
  全部并入单一临界区（字节配额经 `ByteAccount::try_add` 原子检查+入账）。
- **协议边角对齐**：offer 的 hint 必须为 string（缺失/非 string → 400，对齐旧版）；
  `?i` 只接受唯一纯十进制参数（重复/百分号编码 → 400）；长轮询 per-IP 配额只在真正
  挂起时占用（即时应答不计数，对齐旧版）。
- **工程**：静态资源 `Arc<[u8]>` 零拷贝回源；死代码/警告清零；CI 增 Windows/macOS
  编译门禁（push/PR 即验证，不再等发版）、Chrome 必需断言（`CIPHERLANE_REQUIRE_CHROME=1`）、
  deb 巡检断言三 bin + postinst/prerm/postrm 齐全；release 校验 tag↔Cargo.toml 版本；
  deb 补 prerm（升级/卸载停服）/postrm（daemon-reload）；Windows zip 附 SmartScreen 提示。

## Rust 版 CI 首跑后的收口（2026-11-24）

- **tiny_http 任务池丢唤醒**（vendor 补丁 4，见 `vendor/tiny_http/PATCHES.md`）：上游把
  "已被唤醒、还没回到取任务循环"的线程仍算作空闲，浏览器并发建连时多出来的连接任务被
  塞进队列却没人认领——连接已被接受、请求一直没人读，页面停在 loading。4 核环境下约
  1/4 的页面加载中招（回环与局域网地址都会），这正是 Rust 版 CI 在 Linux 上首跑时
  browser 套件里 3 个"页面加载超时"的根因。空闲线程改为先预约再唤醒；回归 g28
  （按路径引入 vendored 的 `task_pool.rs` 直接驱动，上游实现下必失败）+ g27。
- **Windows / macOS 编译门禁补全**：`tests/screenshots.rs` 与 `protocol.rs` 的 g26 用到
  unix 专有接口（libc 原始 socket、SIGTERM），此前在 Windows 上编译测试目标必然失败。
  现按 unix 门控（同 `tests/cli.rs`）。本机用 scratch crate 对全部测试目标做了
  `cargo check --tests --target x86_64-pc-windows-msvc / aarch64-apple-darwin`（零错误
  零警告）；vendored tiny_http 另对 Windows / macOS / musl 三个目标做了类型检查。
  **Windows / macOS 仍然只验证"能编译"，一次都没有真跑过测试**（`tests/protocol.rs`
  的 g26 在 Windows 上不编译；`cli` / `screenshots` 为空目标）。
- **Release 工作流首次空跑**（`gh workflow run release.yml`，只出 artifact 不发布）：Linux 与
  Windows 产物构建成功，macOS 在 `build/package.sh` 第 267 行失败——`$t（server / cli）` 这种
  "变量名后紧跟全角字符"的写法在 macOS 自带的 bash 3.2 下会把后面的字节并进变量名，
  `set -u` 报 unbound variable（Linux 的 dash / bash 5 上正常，同一个 bash 3.2 在 Linux
  容器里也不复现）。相关写法改为 `${变量名}`，`tests/consistency.rs` 新增守卫。
- **v1.0.0 首次打 tag 发布**：三平台构建成功，Publish job 失败——"failed to run git:
  fatal: not a git repository"。该 job 没有 checkout，三条 `gh release` 命令都没带
  `--repo`（空跑不执行 publish job，所以空跑发现不了）。已改为显式 `--repo
  "$GITHUB_REPOSITORY"`；tag v1.0.0 重新指向修复后的提交，再由工作流发布。

## v1.0.1：开机后只监听回环（2026-11-24）

v1.0.0 发布后用户问"开机后服务正常吗"——此前从未测过。查 journal 发现本机有记录的三次
开机 `cipherlane.service` 都由 systemd 自动启动、启动输出都只有一行 `127.0.0.1`：服务
比 Wi-Fi 先启动（最近一次 17:09:05 启动，Wi-Fi 17:09:08 才开始认证），启动时枚举不到
RFC1918 地址，而 `main()` 只枚举一次。托盘 / 启动器打开的是 `/api/version` 现算的
局域网地址（没人监听）→ 连接被拒。

- **修法**（`cipherlane-rs/src/main.rs`"监听器（动态绑定）"）：`Ctx` 持有监听器表与共用
  请求队列 `RequestQueue<T>`；`bind_listener` 绑定地址并起一条泵线程（`recv()` →
  队列）；`ensure_listeners` 在 HOST 未设时枚举地址补绑，调用点有两个——巡检线程
  （`CIPHERLANE_LISTENER_POLL_MS`，默认 1s）与 `/api/version` 处理路径（同步，保证
  提示出去的地址一定已在监听）。所有监听器共用 256 个 worker（= vendored tiny_http 的
  连接上限），取代"每地址各 128 个"。只增不减：地址消失后监听器留着（2 条空闲线程），
  地址回来立刻可用，也免去对 tiny_http 做运行期摘除监听器。
- **`lan` 提示语义变化**：只认监听器表里有的地址（之前是"枚举到的首个 RFC1918 地址"，
  显式 `HOST=127.0.0.1` 时会提示一个没人监听的地址）。
- **测试**：protocol g29–g33 + g12 加强；地址来源可用 `CIPHERLANE_LAN_ADDRS_FILE` 覆盖
  （往文件写 127.0.0.x = "Wi-Fi 拿到地址"），不需要 root。变异验证：停用补绑 → g29/g30/g31
  失败；去掉 `/api/version` 的同步补绑 → g30 失败；`lan` 恢复旧语义 → g31/g32 失败。
  另在临时 docker 容器里用真实网卡地址变化重演了开机顺序（服务先启动、后配地址 →
  局域网地址 200）。
- **监听器自愈**：泵线程退出（= tiny_http 的 accept 线程出错后退出）时把该地址从
  监听器表摘掉，动态模式下巡检下一轮重绑（回环也在维持范围内）；显式 HOST 模式下唯一
  监听器出错则 exit(1)。停机开始后（`SHUTTING_DOWN`）不再补绑。单元测试
  `dead_listener_is_rebound` 用 `unblock()` 触发泵退出来驱动（没有 worker 的队列会让
  测试永远挂着——单元测试里要自己起 `worker()`）。
- `worker()` 从 main 里抽成函数；worker 一个都起不来时退出并报错，起不满时告警。
- **仍未做**：真实重启机器的验证；`unshare -Urn` 在本机被 AppArmor 限制，无特权下
  建不了带 veth 的网络命名空间；systemd 单元未改（`After=network.target` 只管顺序，
  动态补绑后不需要等网络）。
- 顺带：`cipherlane --version` / `cipherlane-cli --version`（`-V`）；CLI 用法标题版本号
  取自 `Cargo.toml`；worker 线程一个都起不来时不再静默（退出并报错）。

## v1.0.2：托盘找得回来（2026-11-29）

用户装完 v1.0.1 后发现"状态栏没有显示"。查 journal：托盘在 11-24 19:18:00 就退出了——
它拉起的服务与它同一秒消失（两者同属一个 app scope，scope 在那一刻结束），没有 panic /
coredump / OOM，对应托盘菜单的「退出（关闭服务并退出托盘）」。托盘只由
`/etc/xdg/autostart` 在登录时拉起一次，之后用户一直用桌面启动器起服务器（启动器不管
托盘），机器又没有重新登录，所以图标缺席了五天，直到升级时才被注意到——与 v1.0.1 无关。

- **修法**（`build/package.sh` 里的 `cipherlane-app`）：打开主页之前 `pgrep -x cipherlane-tray`，
  没有就 `PORT="$PORT" nohup cipherlane-tray` 拉起来（输出进 `app.log`）；已有实例不动。
  `command -v pgrep` / `command -v cipherlane-tray` 任一不成立就整步跳过——pgrep 不存在时
  它的退出码同样是"没找到"，不能当成"托盘不在"。
- **测试**：新增 `tests/packaging.rs`（仅 Linux，3 个用例）——从 `build/package.sh` 里原样
  抽出启动器正文交给 `/bin/sh` 真跑，PATH 上只有替身（curl / pgrep / cipherlane-tray /
  xdg-open）和三个真命令（sed / nohup / mkdir），不碰真实的服务器、托盘、浏览器。变异
  验证 7 种（整段删除 / 去掉 pgrep 检查 / 去掉托盘程序检查 / 不传端口 / 托盘输出不进日志 /
  恒不拉起 / 恒拉起）各有用例会失败。
- **没动的**：`/api/adopt` 在服务已持有令牌时返回 409。托盘被单独杀掉（不是经菜单退出）而
  服务还在时，服务一直留着旧令牌，新托盘只能只读，直到服务重启（已写进 README FAQ）。
  升级时正在跑的托盘继续用旧二进制到下次登录（只是"关于"里的版本号旧）。
