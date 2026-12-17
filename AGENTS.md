# 仓库规则：本地密钥、VPN 信息与主机地址保护

本仓库是公开仓库，任何提交、标签、Release 资产、Issue/PR 或文档修改都视为公开内容。必须遵守：

1. **绝不提交本地配置与密钥**：不提交 `config.json`（仅 `config.example.json` 可提交）、`logs/`、`build/`、`dist/`、`*.exe` / `*.dll`、`*.priv`、`*_key`、`*.pem`、`*.key`、`id_rsa*` / `id_ed25519*` / `id_ecdsa*`、`known_hosts`、`onboard-allocations`、`invitations/`、`onboard-pending/`、`.env*` 或任何真实私钥/令牌。
2. **绝不写出真实 VPN/主机信息**：任何文件（代码、注释、README、测试、示例、提交说明、Release 说明、Issue/PR）中都不能出现本机真实 tinc 网络名、服务名、接口名、VPN IP/网段/网关、本机或 hub 的主机地址/IP/域名、SSH 地址、邀请 URL 或 48 位邀请令牌。
3. **只使用占位示例值**：示例统一使用 `config.example.json` 中的 `example_vpn`、`10.0.0.0/24`；文档中的公网地址只能用 RFC 5737 文档保留网段（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）。
4. **本机动态保护**：`.githooks/pre-commit` 会按本地 `config.json` 与 `.git/info/secret-denylist.txt` 检查暂存内容，`.githooks/pre-push` 会检查待推送提交；提交/推送前不要用 `--no-verify` 绕过。克隆后启用：`git config core.hooksPath .githooks`。
5. **Release 资产**：独立 exe 只能从干净的公开提交（`git archive`）构建；上传前确认打包列表只含 `config.example.json`、不含 `config.json`，并校验 SHA256；绝不使用含本机 `config.json` 的本地构建产物。
6. **发现泄露**：立即停止推送，轮换相关密钥/邀请，并清理历史后再同步远端；不要只删除当前文件而保留历史提交。
