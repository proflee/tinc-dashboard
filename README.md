# tinc控制台win版

[![version](https://img.shields.io/github/v/tag/proflee/tinc-dashboard?label=version)](https://github.com/proflee/tinc-dashboard/tags)
[![platform](https://img.shields.io/badge/platform-Windows-0078D6)](#快速开始)
[![local-only](https://img.shields.io/badge/listen-127.0.0.1%20only-2ea043)](#安全说明)

> **核心便利：两步入网 —— 生成邀请码 → 新设备加入。**
> 在控制台点一下“生成入网凭证”，把一次性入网链接粘贴到新设备并点“在这台电脑加入 VPN”，节点、IP、密钥、hosts、配置、服务和目录权限全部自动完成，不用手工改配置或拷贝私钥。

一个只监听 `127.0.0.1`（端口可配置，默认 8787）的本地网页仪表盘，用于查看当前配置的 tinc 网络（如 `example_vpn`）的运行状态、路由/网关健康、在线设备与连接握手、流量趋势和日志，启停 Windows 服务 `tinc.<net>`，并支持在控制台通过 SSH 登录 Linux hub 生成一次性入网凭证，以及在本机使用该凭证加入 tinc VPN。

**English overview:** tinc控制台win版 (tinc dashboard for Windows) is a local-only web GUI for the tinc VPN daemon on Windows. **Two-step onboarding: generate an invite code → join a new device.** It also monitors the Windows service, TAP adapter, routes, gateway health, online nodes, handshakes, traffic and logs; starts, stops and restarts `tinc.<net>` services; and lets you change the dashboard port in the browser with one-click restart.

**关键词 / Keywords：** tinc 控制台、tinc控制台win版、tinc dashboard、tinc GUI、tinc 图形界面、tinc Windows 面板、tinc VPN 管理、tinc 邀请码、tinc invite、两步入网、生成邀请码、新设备加入、一键入网、tinc 1.1pre、TAP-Windows、节点心跳、流量监控、Windows 服务管理、本地 Web 面板。

它要解决的核心问题很简单：**以前给 tinc 加一台设备，要在 hub 和 Windows 上手工折腾配置、密钥和 IP；现在只需要一个邀请码。** 在能 SSH 登录 hub 的电脑上点一下“生成入网凭证”，把得到的一次性入网链接带到已安装 tinc 与 TAP 驱动的 Windows 电脑上粘贴、点击加入，节点名、IP、密钥、hosts、配置、服务以及目录权限都由工具自动处理。

## 两步入网：生成邀请码 → 新设备加入

1. **生成邀请码**：在能 SSH 登录 hub 的电脑上打开控制台，展开“节点入网 → 生成入网凭证”，填写 hub 地址与 SSH 凭据，一键生成一次性入网 URL；节点名与 IP 可留空自动分配。
2. **新设备加入**：在另一台已安装 tinc 与 TAP 驱动的 Windows 上打开控制台，在“节点入网 → 在这台电脑加入 VPN”粘贴链接并点击加入，程序会自动完成 `tinc join`、配置与密钥写入、服务注册和目录权限收紧。

## 为什么做这个工具：从手工配置到一个邀请码

### 以前：每加一台设备都要手工来一遍

- 在 hub 的 `/etc/tinc/<net>/hosts/` 下手工新建节点文件、填写 `Subnet`，自己维护节点名和 IP 不冲突；
- 手工生成、复制、放置节点密钥；hub 是 tinc 1.1pre18 兼容模式时，还要额外处理兼容旧客户端的 RSA 密钥；
- 在 Windows 上手工写 `tinc.conf`、`hosts/`、`tinc-up.bat`、`tinc-down.bat`，注册并启动 `tinc.<net>` 服务；
- 最后再检查邀请文件权限、配置目录权限、TAP 网卡和服务状态。

步骤繁琐、依赖记忆；设备一多，IP 冲突、密钥放错位置、私钥或配置目录被普通用户可读等隐患很容易漏掉。

### 现在：只需要一个邀请码

| 环节 | 以前 | 现在 |
| --- | --- | --- |
| 节点名与 IP | 手工挑选并记录，容易冲突 | 可留空自动生成节点名（`win_<6位hex>`）并从地址池分配 IP，也可手动指定；分配结果持久记录在 hub 的 `onboard-allocations`，避免重复分配 |
| 邀请与 Subnet | 手工执行 `invite`、编辑 `hosts/<节点>` | 控制台填写 hub 地址与 SSH 凭据后一键生成；自动注入 `Subnet`、设置邀请有效期、幂等安装并校验 `invitation-accepted` hook |
| 密钥 | 手工生成、传递、放置 | 每台设备由 tinc `join` 在本机独立生成 Ed25519 密钥；兼容模式需要的 RSA 密钥按节点单独生成，随加密邀请载荷传递，不复用已有私钥 |
| Windows 端配置 | 手工写配置和启动脚本、建服务、改权限 | 粘贴邀请链接点击加入：检查环境 → 执行 `join` → 写入配置和启动脚本 → 收紧配置目录 ACL → 注册并启动服务；失败时尽量回滚本次新建的配置与服务，不覆盖已有配置 |
| 凭证传递 | 配置、密钥、口令分散传递 | 一张一次性入网链接（`host:port/keyhashcookie`），默认 3 小时有效、只能成功使用一次；不写入配置、日志或页面导出 |

使用这一流程的前提保持不变：hub 需为可 SSH 登录的 Linux tinc 1.1pre 版本；目标 Windows 需已安装 tinc 与 TAP 驱动并授予管理员权限；把 `TincDashboard.exe` 复制过去即可，无需携带任何手工整理的密钥或配置。hub 若启用了 `StrictSubnets` 或 `TunnelServer`，自动注入 `Subnet` 会被拒绝，需要管理员按提示在 hub 上手工配置该节点的 `Subnet`；本工具也不会自动安装驱动、修改防火墙或暴露公网端口。

具体操作步骤、回滚与安全细节见下文“节点入网”一节。

## 快速开始

1. 独立 exe 版：直接双击 `TincDashboard.exe`，UAC 提示点“是”（程序会自动请求管理员权限并按配置端口打开页面，默认 `http://127.0.0.1:8787/`，端口可在页面“控制台访问设置”中修改）。测试或自动化可用参数 `--no-elevate --no-open`；`--no-open` 只启动后端不打开浏览器。
2. 源码版：双击 `start-dashboard.bat`（会弹出 UAC，请点“是”），浏览器会按 `config.json` 中的端口自动打开页面（默认 `http://127.0.0.1:8787/`）；源码版生成邀请功能需要 `paramiko`（`py -3 -m pip install paramiko`），独立 exe 已内置依赖。
3. 或在 PowerShell 中运行：`powershell -NoProfile -ExecutionPolicy Bypass -File .\start-dashboard.ps1`。
4. 可选的日志“开机自启”：以管理员身份运行 `install-task.ps1`，注册计划任务 `TincDashboard`（当前用户登录时以最高权限启动后端）。

后端必须拥有管理员权限，页面上的“启动 / 停止 / 重启”按钮才能操作 Windows 服务；非管理员也可查看只读状态。

## 网页端口设置

- 控制台默认监听 `127.0.0.1:8787`，端口不是固定的：可在页面底部的“控制台访问设置”中修改为 1–65535 的任意端口，保存时会先检查新端口是否可用，并写回 `config.json` 的 `port` 字段（其余配置保持不变）。
- 保存新端口后不会立即切换：页面会提示“需要重启控制台才能生效”，并提供“立即重启生效 / 稍后”两个选择。点击“立即重启生效”后，程序会先用新配置启动新进程并确认新端口可访问，再退出旧进程，页面随后自动跳转到新地址；如果新进程启动失败或超时，会保留旧端口继续服务并提示错误。
- 选择“稍后”或直接关闭页面时，新端口会在下次重启程序（或系统重启后重新启动）时生效；重新打开页面时若发现配置端口与当前运行端口不一致，会再次提示重启。也可手动修改 `config.json` 的 `port` 后重启程序。
- 源码启动脚本 `run-server.ps1` 与 `start-dashboard.ps1` 会读取 `config.json` 中的端口；`port` 只影响本机回环监听端口，不会改变“只监听 127.0.0.1”的限制。
- 页面“控制台访问设置”卡片和页脚会显示当前版本号。

## 页面内容

- 顶部：整体健康状态（正常 / 部分异常 / 已停止 / 服务未注册）、启动 / 重启 / 停止按钮、网络选择（记住上次选择）、自动刷新（默认 3 秒，可暂停 / 继续；暂停后仅停止在线设备、tinc 连接与流量趋势的自动更新，本机运行状态仍持续刷新；后台节点心跳不受暂停影响）、导出 JSON、浅色 / 深色主题切换（默认跟随系统，手动切换后会记住）、手动刷新。
- 运行状态：`tinc.<net>` 服务、启动类型、PID、tinc 版本、TAP 驱动；NDIS6 驱动会显示兼容性提示。
- 节点心跳：后端独立线程每 5 分钟检查一次当前节点到主机的连接（服务、网卡、VPN 地址、路由、主机网关可达性），不受页面暂停刷新影响；显示上次 / 下次检查时间、连接状态与最近自动处理结果。确认断线后会自动重启运行中的 `tinc.<net>`（或启动未手动停止的服务），带短时复核、10 分钟冷却和每小时最多 3 次限制；通过控制台手动“停止 VPN”后不会自动启动。默认仅对 `default_net` 启用自动处理，其他网络只记录状态；可在网络配置中用 `heartbeat_enabled` / `heartbeat_auto_recover` 覆盖。
- 网络与网关：虚拟网卡状态、IPv4 地址、网关 ping 结果（每个网络默认最多每 30 秒实测一次，期间显示缓存结果与“x 秒前”）。
- 健康检查：服务运行、网卡已连接、VPN 地址、路由网段、网关可达、网关节点在线。
- 在线设备：解析 `tinc dump nodes/subnets/connections`，展示节点、VPN 地址、连接地址、路径、RTT、收发流量与在线状态；支持按节点 / VPN 地址 / 连接地址搜索、按在线 / 离线筛选、点击表头按节点 / RTT / 收发 / 状态排序。
- 流量趋势：对在线对端节点的 tinc 计数器做定时采样，计算上 / 下行速率并绘制最近 60 个采样点的曲线（仅保存在后端内存，后端重启或控制操作后重新采样）。数据包含低频网关 ping 探测流量（默认每 30 秒 3 个 ping，约数百字节），空闲时出现小尖峰属正常现象；多跳网络中继流量可能被重复计入，仅作趋势参考。
- 路由表：虚拟网卡上的 IPv4 路由（解析 `route.exe print -4` 的活动路由，Metric 为路由打印值，含接口跃点数）。
- tinc 连接与握手：对端地址/端口、Options、Socket、Status、握手/加密状态、cipher/digest/MAC、RTT/PMTU。
- 最近日志与事件：读取服务 `--logfile` 日志尾部（最新在上），支持关键字过滤与“仅看异常”；整块可折叠（默认折叠，折叠时仍显示行数，点击“展开日志 / 收起日志”切换，选择会记住）。
- 控制台操作记录：`logs/actions.log` 最近的操作结果。
- 控制台访问设置：页面底部可修改网页监听端口并查看当前运行端口与版本；保存后提示是否立即重启使新端口生效。
- 节点入网：默认折叠，点击标题栏的“展开节点入网 / 收起节点入网”切换，展开状态会记住；包含“生成入网凭证”与“在这台电脑加入 VPN”两个区域。

## 节点入网（生成凭证 / 另一台 Windows 加入）

### 前置条件

- hub 为 Linux，已运行 tinc 1.1pre 系列（支持 `invite` / `reload`，如 1.1pre17 或更新版本），SSH 使用 root 账号登录；exe 会自动探测 `tinc` 路径、版本和配置目录（如 `/etc/tinc/<net>`）。
- 若 hub 运行 tinc 1.1pre18 兼容模式（`ExperimentalProtocol = no`），exe 会自动在 hub 配置目录幂等安装并校验 `invitation-accepted` hook，并为每个新节点单独生成一对 RSA 密钥以兼容旧客户端握手；请确保 hub 配置目录仅 root 可写。
- hub 未启用 `StrictSubnets` 或 `TunnelServer`（它们是推荐开启的安全加固项；启用时自动注入 Subnet 会被拒绝，程序不会自动关闭它们，而是明确报错并停止，需管理员在 hub 上人工配置该节点的 `Subnet`）。
- 目标 Windows 已手动安装 tinc 与 TAP-Windows 驱动；exe 只负责加入，不打包 tinc 与驱动。加入端需要管理员权限。
- 网络为 IPv4 `/24`，地址池默认是网段内 `.10`–`.240`（可配置），自动跳过网关、网络/广播地址、已有 hosts、未使用邀请和已分配记录。生成凭证时可手动填写节点 IP：必须位于同一网段，且不能是网关、网络/广播地址或已被 hosts、未使用邀请、已分配记录占用的地址；留空则按上述地址池自动分配。

### 在 hub 侧生成入网凭证

1. 打开已连接 hub / 拥有 hub SSH 权限的那台电脑上的控制台，在“节点入网 → 生成入网凭证”中选择 VPN 网络，填写 hub 地址、SSH 端口（默认 22）、用户名（默认 root）以及 SSH 密码或私钥文件（可填私钥口令）。选择“私钥文件”时路径可留空，程序会依次自动尝试本机 `%USERPROFILE%\.ssh` 下的 `id_ed25519`、`id_ecdsa`、`id_rsa`（不读取 `ssh-agent` 或 `~/.ssh/config`），全部失败时再提示填写私钥路径或改用密码。
2. 节点名与节点 IP 均可留空：节点名留空自动生成（`win_<6位hex>`），手动填写时只能包含字母、数字、下划线，最长 32 位（tinc 不支持连字符）；节点 IP 留空从地址池自动分配，也可手动填写可用 IPv4 地址。节点名与 IP 在生成凭证时确定并随凭证固定，加入端不再修改。有效期默认 3 小时。
3. 首次连接 hub 会显示 SSH 主机密钥的 SHA256 与 MD5 指纹，需人工核对后点击“信任并继续”；确认后仅把该公钥保存到本机 `logs/ssh_known_hosts`，以后密钥变化会被拒绝。
4. 生成成功后页面仅显示一次完整入网 URL（`host:port/keyhashcookie`），提供“复制 URL”与“清除显示 / 清空凭证与密码”。URL 不会写入配置、日志、`/api/status`、`/api/export`、localStorage 或命令行参数。

生成过程会在 hub 上执行：

- 按需设置 `InvitationExpire`（`tinc set`）并执行 `tinc reload`；注意它是 **hub 全局配置项**，修改后会影响该网络所有未使用的邀请，而不仅是当前这张凭证。若当前值已等于目标值则不会重复修改。
- 执行 `tinc -n <net> invite <node>`，并在 hub 的 `invitations/` 邀请文件首行 `Name = <node>` 之后注入 `Subnet = <分配IP>/32`；客户端的 `tinc join` 会将该 Subnet 写入自己的 `hosts/<node>`。生成时会把 `invitations/` 目录收紧为 `700`、本次邀请文件收紧为 `600`（仅 root 可读），并跳过符号链接；若之后注入或保存分配记录失败，会删除本次创建的邀请文件（按 `Name` 定位）且不返回 URL。
- 在 hub 配置目录的 `onboard-allocations` 文件（权限 600）追加一行 `<node> <IP>/32`。这是因为 hub 接受邀请后会删除已使用的邀请文件，且只向 `hosts/<node>` 写入公钥，不保存 Subnet；持久化记录可避免节点离线或 hub 重启后重复分配同一 IP。若写入分配记录失败，会删除本次邀请文件、不返回 URL。若手动删除了某节点并想复用其节点名/地址，需要自行清理该文件中的对应行。
- 在 hub 配置目录幂等安装并校验 `invitation-accepted` hook（`chmod 700`，仅 root 可执行）；若已存在同名但内容不同的脚本会拒绝覆盖并中止生成。同时创建/维护 `onboard-pending/` 目录（700），用于暂存待生效节点公钥。
- 为兼容模式下的新节点使用 `tinc generate-rsa-keys` 在临时隔离目录中为该节点独立生成一对新的 2048 位 RSA 密钥：公钥写入 `onboard-pending/<node>.pub`（600），待 tinc 接受邀请创建 `hosts/<node>` 后由 hook 追加入 host 文件并删除待处理公钥；私钥与公钥 PEM 以 base64 + 标记块形式追加到邀请文件末尾（邀请文件保持 600），随加密邀请载荷传给加入端。生成或校验失败时会删除临时目录、本次邀请文件与待处理公钥，且不返回 URL。

### 在另一台 Windows 上加入

1. 把新 exe 与入网 URL 带到已安装 tinc 的目标 Windows（只需复制 `TincDashboard.exe` 即可；首次运行会在 exe 同目录生成 `config.json`）。
2. 双击 `TincDashboard.exe` 并在 UAC 提示中选择“是”，浏览器会自动打开控制台。
3. 在“节点入网 → 在这台电脑加入 VPN”中选择目标网络（与生成凭证时的网络一致），粘贴 URL，点击“在这台电脑加入 VPN”。
4. 程序会检查管理员权限、tinc 目录及其 ACL、TAP 网卡以及是否已有同名配置或服务；检查通过后执行 `tinc -n <net> join`（URL 通过 stdin 传入），由 tinc 在本机新生成独立密钥（不复制任何现有节点私钥）；Windows 版 tinc 1.1pre17 成功接受邀请后可能返回退出码 1，程序会同时校验 `tinc.conf` 已生成且输出包含 `Invitation successfully accepted.` 才判定成功。随后从邀请载荷提取为本次入网生成的 RSA 密钥材料：将私钥写入 `rsa_key.priv`、RSA 公钥写入本机 `hosts/<node>`，清理 `hosts/<hub>` 中的密钥标记块与 `invitation-data`，并扫描配置目录确认无标记或私钥残留；若缺少密钥材料（例如旧版工具生成的凭证）或清理失败则报错并回滚新配置目录。随后把该网络配置目录 ACL 收紧为仅 SYSTEM 与 Administrators 完全控制，再写入 `tinc.conf`、`tinc-up.bat`、`tinc-down.bat`，注册并启动 `tinc.<net>` 服务，最后写回加入后的 `config.json` 并刷新仪表盘。
5. 若 `<tinc_dir>\<net>` 已存在任何文件/子目录或同名服务，程序不会覆盖并会拒绝继续；已有配置时“加入”按钮直接禁用。若 `tinc` 目录或其 `tinc.exe`/`tincd.exe` 对普通用户可写（或所有者不是管理员/SYSTEM），程序会以 `unsafe_tinc_dir` 拒绝执行并在界面禁用加入。若失败，会在可能的情况下回滚本次新建的服务与配置目录，但仍建议在重试前检查日志与目录。

### 入网相关安全说明

- 每台设备通过 tinc 原生 `join` 在本机独立生成 Ed25519 密钥；兼容模式需要的 RSA 密钥也按节点在 hub 临时目录中单独新生成（每节点一对），不复用、不复制现有节点私钥。该 RSA 私钥只存在于权限 600 的 hub 邀请文件并经加密邀请载荷传输，加入端写入 `rsa_key.priv` 后立即清理 host 标记块与 `invitation-data`；缺少密钥材料或检测到残留时程序会删除新配置目录并拒绝继续。
- SSH 密码、私钥口令只在本次请求内存与页面输入框中使用，不写入配置、日志或浏览器存储；请求成功、终态失败或取消指纹时会清空密码/口令字段。私钥路径只接受本机绝对路径，拒绝 UNC 网络共享路径（避免管理员进程访问远程共享或泄露凭据）。HTTP 控制台仍只监听 `127.0.0.1`，不新增公网注册/邀请接口。
- 所有入网 POST 接口要求页面令牌、同源 `Origin` 与 `Content-Type: application/json`，请求体上限 16 KB；所有 GET/POST 还校验 `Host` 必须匹配当前监听端口对应的回环地址（`127.0.0.1:<port>` / `localhost:<port>` / `[::1]:<port>`），并拒绝非回环绑定。错误信息与日志会脱敏完整/截断的入网 URL 与 48 位邀请令牌。
- 加入端会验证 `tinc` 安装目录及 `tinc.exe`/`tincd.exe` 仅由管理员/SYSTEM/当前提权账号可写，且所有者受信任；否则拒绝执行（防止普通本地用户通过可写目录替换程序或读取私钥）。加入后网络配置目录 ACL 自动收紧为仅 SYSTEM 与 Administrators 完全控制。
- hub 侧 `onboard-allocations` 权限 600，`invitations/` 目录 700、邀请文件 600，`onboard-pending/` 目录 700、待处理公钥 600，`invitation-accepted` hook 权限 700（内容固定且同名冲突不覆盖）；SSH 主机密钥首次连接必须由用户核对指纹后保存到 `logs/ssh_known_hosts`，之后密钥变化会被拒绝。
- 入网 URL 视为一次性高价值凭证：只能成功使用一次；请通过可信渠道发送，勿粘贴到聊天群、文档或日志，也不要截图带 URL 的界面。hub 侧 `tinc invite` 默认会清理超过 1 周的旧邀请文件；如怀疑泄露，可删除 hub 上 `invitations/` 中对应节点的邀请文件立即作废该 URL。

## 安全加固建议（避免 VPN 被攻破）

以下措施针对本机与 hub 的高价值入口；本工具已内置其中可在代码层强制执行的检查。

### Windows 本机

- **目录权限**：`tinc` 安装目录、各网络配置目录和私钥只能由管理员与 SYSTEM 修改/读取。Windows 数据盘（如 `D:\`）新建的目录可能继承 `Authenticated Users:(M)`，导致普通本地用户可读私钥、替换 `tinc.exe`/`tincd.exe` 或篡改配置。建议执行（管理员 PowerShell，路径按实际调整）：
  ```powershell
  # 安装目录：仅管理员与 SYSTEM 可写，普通用户只读（去掉 Authenticated Users 的修改权限）
  icacls "D:\Program Files\tinc" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"
  # 所有私钥文件：仅 SYSTEM 与 Administrators 可访问
  Get-ChildItem "D:\Program Files\tinc" -Recurse -Force -File -Filter *_key.priv | ForEach-Object { icacls $_.FullName /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" }
  # 新建的网络配置目录（例如另一台 Windows 加入后）：仅 SYSTEM 与 Administrators 完全控制
  icacls "D:\Program Files\tinc\<net>" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
  ```
  本工具的“加入”流程与本机状态检测（`/api/onboard/info`）会检查 `tinc` 目录及其中所有 `.exe`/`.dll` 的所有者和写权限；存在非管理员可写时加入会被拒绝（`unsafe_tinc_dir`），界面会显示原因并禁用加入。加入成功后写入的新网络配置目录会自动收紧为仅 SYSTEM 与 Administrators 完全控制。
- **控制台发行目录**：`dist\TincDashboard` 只允许管理员写入、普通用户读取执行（同样可去掉 `Authenticated Users` 的修改权限并仅授予 `Users:(OI)(CI)RX`），避免普通用户替换 `TincDashboard.exe`、`config.json` 或静态文件后借管理员启动执行恶意代码。建议把发行目录放在 `Program Files` 或权限已收紧的目录。
- **TAP 网卡与防火墙**：加入后的 TAP 网卡建议在 Windows 设置中保持“公用网络”配置文件，并启用 Windows 防火墙；只允许需要的入站端口。不使用时可在控制台“停止 VPN”。
- **服务账户**：`tinc.<net>` 服务默认以 `LocalSystem` 运行，因此收紧 `tinc` 目录后仍能读取自身配置和私钥；请确保不要把它改为普通用户账户运行（否则需单独授权配置目录）。
- **私钥**：每台设备独立生成，不复制、不导出；备份时按机密文件处理（加密介质，不放入云盘/聊天）。

### Linux hub

- **SSH**：优先使用带口令的私钥登录；在 `sshd_config` 中限制 root 登录方式（如 `PermitRootLogin prohibit-password` 或 `no` 并使用受限 sudo 账号），仅允许可信来源 IP 访问 22 端口，启用失败锁定；不要复用其他服务的密码。本工具首次连接必须人工核对主机密钥指纹，之后指纹变化会直接拒绝连接——此时不要删除 `logs\ssh_known_hosts` 了事，应先排查中间人或主机重装。
- **文件权限**：hub 上 `/etc/tinc/<net>` 建议 `chmod 700` 且属主 root，`rsa_key.priv`、`ed25519_key.priv`、`onboard-allocations`、邀请文件保持 `600`；本工具生成邀请时会强制 `invitations/` 为 `700`、本次邀请文件为 `600`，并在 hub 配置目录维护 `invitation-accepted`（700）与 `onboard-pending/`（700，公钥文件 600）。
- **tinc 加固项**：建议在 hub 的 `tinc.conf` 中启用 `StrictSubnets = yes` 与 `TunnelServer = yes`，防止已入网节点伪造其他网段/IP。本工具不会自动关闭它们；如果已启用，自动注入 Subnet 的便捷入网会被拒绝，请由管理员在 hub 的 `hosts/<节点>` 中人工写入 `Subnet = <IP>/32` 后再完成入网。
- **邀请有效期**：`InvitationExpire` 是全局配置，默认 3 小时已比长期有效更安全；确需更短可在页面填写（最小 0.1 小时），页面会执行 `tinc set` + `tinc reload`。怀疑 URL 泄露时，立即删除 hub 上 `invitations/` 中对应节点的文件即可让该 URL 失效（文件名与节点名不同，可按文件首行 `Name = <节点>` 定位）。
- **网络暴露面**：防火墙仅对可信 IP 放行 SSH 与 tinc 的 12350 端口（UDP/TCP）；不要在公网暴露 tinc 控制口或额外转发端口。`tinc` 1.1pre17 是较旧的预发布版本，条件允许时应评估升级并在测试后替换。
- **邀请 URL 传递**：复制后立即在目标机粘贴并清空剪贴板；不要通过聊天群、邮件正文、文档、工单或截图传递 URL。

## 文件说明

| 文件 | 作用 |
| --- | --- |
| `appsettings.py` | 版本号、端口校验、端口占用检查与 `config.json` 端口保存 |
| `server.py` | 本地 HTTP 服务、`/api/status`、`/api/export`、`/api/control`、`/api/logs`、`/api/settings`、`/api/settings/restart`，只绑定 `127.0.0.1` |
| `collector.py` | 调用 `tinc.exe dump ...` 与 `collect_net.ps1`，生成状态 JSON；维护流量采样历史与 30 秒 ping 结果缓存 |
| `winsec.py` | 共享的 tinc 目录自动探测与 ACL 安全校验（自动探测跳过普通用户可写的目录，供 `collector.py` 与 `onboard.py` 复用） |
| `collect_net.ps1` | 单次 PowerShell 采集：服务状态、网卡/IP/路由、网关 ping、是否管理员（使用 .NET/注册表接口，支持 `-SkipPing`） |
| `control.py` | 服务启停白名单逻辑（仅允许配置中的 `tinc.<net>` 的 start/stop/restart） |
| `onboard.py` | hub SSH 探测与邀请生成（paramiko，TOFU 主机密钥确认、分配记录持久化、安装/校验 `invitation-accepted` hook、为兼容模式新节点生成独立 RSA 密钥）、本机 `tinc join` 与密钥材料注入/清理、配置/服务/ACL 处理 |
| `config.json` | 监听地址/端口、刷新间隔、ping 缓存间隔、网络列表、服务名、接口名、期望 IP/网段/网关；`tinc_dir` 可选，省略或留空时自动探测 `ProgramFiles` 等环境变量目录、C–F 盘 `Program Files\tinc` / `tinc` 与 PATH 中的 `tinc.exe` / `tincd.exe`，也可手动指定实际路径；可选 `heartbeat_interval_seconds`（默认 300，小于 30 会回退为 300）、`heartbeat_auto_recover`（默认 true）及网络级 `heartbeat_enabled`（默认仅 `default_net` 启用自动处理）；可选 `onboarding` 配置块（hub 默认地址/端口/用户/网络、默认有效期秒数、IP 池范围） |
| `static/` | 前端页面（原生 HTML/CSS/JS，无外部 CDN 依赖；`onboard.js` 负责入网交互） |
| `start-dashboard.bat` / `start-dashboard.ps1` | 一键以管理员启动后端并打开浏览器 |
| `run-server.ps1` | 后台启动后端（隐藏窗口，日志写入 `logs/server.out.log`、`logs/server.err.log`、`logs/server.pid`） |
| `install-task.ps1` | 注册开机登录自启的计划任务 |

## 安全说明

- HTTP 服务强制只绑定回环地址（`127.0.0.1`；配置为非回环地址时拒绝启动），不提供局域网访问；所有请求校验 `Host` 白名单，防御 DNS rebinding。页面返回强 CSP、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Cross-Origin-Resource-Policy: same-origin` 与 `Cache-Control: no-store`。
- 控制接口 `POST /api/control` 校验页面内嵌令牌（`X-Tinc-Token`）、`Origin` 与 `Content-Type: application/json`，不发送 CORS 头，其他网页无法跨站调用。
- 后端只接受配置白名单中的网络与 `start / stop / restart` 动作，通过 Windows 服务控制实现，不执行任意命令。
- 只读接口 `GET /api/status`、`GET /api/export`、`GET /api/settings` 与 `GET /api/logs` 仅在本机回环地址可访问，不要求令牌；导出接口带 `Content-Disposition: attachment` 便于浏览器下载状态快照。`POST /api/settings` 与 `POST /api/settings/restart` 和其他写接口一样校验页面令牌、`Origin` 与 `Content-Type`。
- 入网接口 `POST /api/onboard/invite` 与 `POST /api/onboard/join` 同样校验页面令牌与 `Origin`，不发送 CORS 头；单次请求体上限 16 KB。SSH 主机密钥首次连接必须由用户核对指纹后才保存到本机 `logs/ssh_known_hosts`。
- 入网 URL、SSH 密码与私钥口令不写入 `config.json`、`logs/actions.log`、状态/导出 JSON 或 localStorage；日志只记录动作摘要（节点/IP/结果）。
- 多个网络共用同一虚拟网卡且网段重叠时：启动某网络时若检测到其他 `tinc.*` 服务在运行，会拒绝并提示先停止。
- 未注册服务的网络（例如已写入配置但尚未启动过的网络）会显示“服务未注册”，按钮禁用。

## 接口

- `GET /api/status?net=example_vpn`：完整状态 JSON（含 `traffic` 流量采样与 `ping.age_seconds`）。
- `GET /api/export?net=example_vpn`：下载当前网络的完整状态 JSON 快照（`attachment`）。
- `POST /api/control`：Body `{"net":"example_vpn","action":"start|stop|restart"}`，需 `X-Tinc-Token` 头。
- `GET /api/logs`：最近 20 条操作记录（含 `invite` / `join` / `settings` 动作，消息已脱敏）。
- `GET /api/settings`：返回 `version`、`current_port`（当前运行端口）、`configured_port`（`config.json` 中配置端口）、`restart_required` 与访问 URL。
- `POST /api/settings`：Body `{"port":8080}`；校验 1–65535 与端口是否可用后写回 `config.json`，返回 `restart_required`，不会自动重启；需 `X-Tinc-Token` 头。
- `POST /api/settings/restart`：Body `{}`；当 `configured_port` 与 `current_port` 不同时，在新端口启动新进程并确认 `/api/settings` 可访问后退出旧进程，失败时保留旧服务并返回错误；需 `X-Tinc-Token` 头。
- `GET /api/onboard/info`：只读返回本机管理员状态、tinc 目录/版本、`tinc_dir_safe`（目录及 exe/dll 是否受管理员保护）、TAP 网卡、配置是否存在、hub 默认值与网络列表。
- `POST /api/onboard/invite`：Body 含 `host/port/user/auth/password|key_path/passphrase/net/node/expire_hours`（首次确认主机密钥时附 `trust_fingerprint`），返回一次性 `url`、`node`、`ip` 等；需 `X-Tinc-Token` 头。
- `POST /api/onboard/join`：Body 含 `url`、`net`、可选 `tinc_dir`，在本机加入 VPN 并注册服务；需 `X-Tinc-Token` 头。失败 `code` 含 `invalid_invite` / `need_admin` / `tinc_not_found` / `unsafe_tinc_dir` / `already_joined` / `service_exists` / `no_tap` / `join_failed` / `service_failed`。

## 设计参考（GitHub 同类项目）

仅借鉴交互思路，代码均为本机原生实现，未复制第三方源码：

| 项目 | 借鉴点 | 未采纳及原因 |
| --- | --- | --- |
| [eylandoo/DejTunnel](https://github.com/eylandoo/DejTunnel) | tinc 节点在线/离线总览；节点信息 JSON 导出 | 未引入远端节点删除或任意配置改写；入网仅使用 tinc 原生 `invite` / `join`，SSH 仅用于在 hub 生成邀请和设置邀请有效期 |
| [tinc-boot/tinc-web-boot](https://github.com/tinc-boot/tinc-web-boot) | 本地 Web 控制面板、启动后自动打开浏览器 | 未引入一键生成网络与 hosts 同步（避免自动生成/改写 tinc 配置与密钥） |
| [wg-easy/wg-easy](https://github.com/wg-easy/wg-easy) | 客户端列表搜索/过滤/排序、Tx/Rx 流量图表、明暗主题 | 未引入多客户端批量操作、2FA、Prometheus 指标与多语言（本机单机定位，后端只做网络级服务控制） |
| [furlongm/openvpn-monitor](https://github.com/furlongm/openvpn-monitor) | 当前连接与流量监控视图 | 未引入地理位置解析（需要外部查询或数据库，违背本机离线与零外部依赖原则） |

## 常见问题（FAQ）

- **tinc 在 Windows 上有没有图形界面 / 控制面板？** 有，本项目就是 Windows 下的 tinc 本地网页控制台（tinc dashboard / tinc GUI），无需安装额外 Web 服务，双击 `TincDashboard.exe` 即可使用。
- **如何查看 tinc VPN 在线节点、流量和握手状态？** 打开控制台首页即可查看运行状态、健康检查、在线设备、流量趋势、路由表、tinc 连接与握手、日志和节点心跳。
- **如何生成 tinc 邀请码并让另一台 Windows 加入？** 在“节点入网 → 生成入网凭证”中填写 hub 的 SSH 信息后生成一次性入网链接；另一台已安装 tinc 与 TAP 驱动的 Windows 在“在这台电脑加入 VPN”粘贴链接即可完成加入。
- **控制台会暴露到局域网或公网吗？** 不会，HTTP 服务强制只监听 `127.0.0.1`；端口可在页面底部“控制台访问设置”中修改（默认 8787），保存后会提示是否立即重启生效。
- **需要手动填写 tinc 安装目录吗？** 不需要。`config.json` 中的 `tinc_dir` 可省略或留空，程序会自动探测 `ProgramFiles` 等环境变量目录、C–F 盘 `Program Files\tinc` / `tinc` 以及 PATH 中的 `tinc.exe` / `tincd.exe`；自动探测只接受仅管理员/SYSTEM 可写的目录（避免普通用户替换可执行文件），也可在 `config.json` 中手动指定 `tinc_dir`。
- **支持哪些 tinc 版本？** 面向 Windows 上的 tinc 1.1pre 系列；自动入网需要 Linux hub 的 tinc 支持 `invite` / `reload`（如 1.1pre17 或更新版本），详见“节点入网”和“已知限制”。

## 已知限制

- 流量趋势仅保存在后端进程内存中（最多 60 个点，约 4–5 分钟），重启后端或执行启停/重启操作后重新采样。
- 网关 ping 结果默认缓存 30 秒（可在 `config.json` 中通过 `ping_interval_seconds` 调整，最小 5 秒）；缓存期间的网关可达性为最近一次实测结果。
- 节点心跳首次检查在服务启动约 2 秒后执行，之后按周期运行；自动处理记录写入 `logs/actions.log`，最近一次自动处理详情显示在页面心跳卡片中；通过控制台手动停止的标记保存在 `logs/heartbeat-state.json`（仅保存网络名列表，不含敏感信息；手动停止或恢复时写入）。暂停刷新期间页面仅请求本机状态，不再调用 `tinc dump nodes/subnets/connections`，也不会因页面轮询触发新的网关 ping；后台心跳仍按周期（默认 5 分钟）探测主机连接。流量趋势与在线设备保持暂停前的数据，恢复或手动刷新后更新。
- 源码版与独立 exe 版不能同时监听同一端口（默认 8787）。
- 自动入网目前仅支持 Linux hub + root SSH、tinc 1.1pre 系列（支持 `invite`/`reload`）与 IPv4 `/24` 网络；hub 启用 `StrictSubnets`/`TunnelServer` 时不会自动改写或关闭其配置，而是提示由管理员人工配置 Subnet 后再入网。
- 加入端要求管理员权限和已手动安装的 tinc + TAP 驱动；不会自动安装驱动、下载 tinc 或修改防火墙/公网端口。
- 在 tinc 1.1pre18 兼容模式（`ExperimentalProtocol = no`）hub 上，只有新版 exe 生成的邀请包含新节点 RSA 密钥材料；旧版工具生成的邀请会被加入端以 `invalid_invite` 拒绝。若 hub 已存在同名但内容不同的 `invitation-accepted` 脚本，生成邀请会直接报错而不会覆盖。

## 停止后端

- 独立 exe 版：结束 `TincDashboard.exe` 进程（任务管理器，或管理员 PowerShell：`Stop-Process -Name TincDashboard -Force`）。
- 源码版：结束 `logs/server.pid` 中的进程，例如：`Stop-Process -Id (Get-Content .\logs\server.pid)`。
