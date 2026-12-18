# RustDeskMCP 跨跳板 SSH / SFTP 隧道运维指南

本模块通过 RustDesk 内置 `PORT_FORWARD` TCP 隧道，从开发本机直连院内 Linux 服务器（如 `192.168.1.39:22`），全程**零 GUI 截图点击、院内 Windows 跳板机磁盘 0 落盘、SSH 凭据 0 进 AI 上下文**，并内置医疗生产护栏。

## 1. 新增 MCP 工具清单

| 工具 | 用途 | 内置安全护栏 |
|---|---|---|
| `list_ssh_targets` | 只读列出本机已登记的 SSH 目标（`alias`/`peerId`/`remoteHost`/`port`/`username`/`authType`） | 严禁返回或打印密码、私钥口令与私钥正文 |
| `peer_sftp_list` | 列出院内 Linux 目录 | 协议层精确区分 `file` / `dir` / `symlink` / `fifo` / `socket` / `device` |
| `peer_sftp_download` | 经隧道流式直下到开发本机（跳板机 0 落盘） | 打开前 `lstat` 立即拒绝 `fifo`/`socket`/`device`（如 `/tmp/clr-debug-pipe-*`）；下载后核对字节数并执行双端 `SHA-256` 校验 |
| `peer_sftp_upload` | 经隧道直传院内 Linux | 先传同目录 `.part.<rand>` → 核对字节数与双端 `SHA-256` → 原子 `rename`；异常自动清理 `.part`；默认拦截覆盖 `appsettings*.json`、`NLog.config`、`web.config`、`*.conf`、`.env`、`application*.yml/properties`（需显式 `allowConfigOverwrite=true`） |
| `peer_ssh_exec` | 经隧道执行非交互命令，返回 `exitCode`/`stdout`/`stderr`/`durationMs` | 默认 `mode="readonly"`：拦截 `systemctl/supervisorctl/service` 的启停重启、`kill/pkill`、`rm/mv/dd`、`reboot/shutdown`、`sed -i` 及写向业务目录的重定向，仅允许只读排查和向 `/root/ops-stage-*` 或 `/tmp/ops-stage-*` 归档；`mode="ops"` 供全局审批 Hook 弹窗确认 |

## 2. 本机受保护配置（零上下文泄露）

所有 MCP 工具入参均**禁止**接收明文密码或私钥（JSON Schema `additionalProperties: false` 硬拦）。凭据统一存放于本机受保护配置文件：

- **Windows 路径**：由 `list_ssh_targets` 返回的 `configPath` 权威指定（与 `Config::file()` 同目录，通常为 `%APPDATA%\RustDeskMCP\config\ssh_targets.toml` 或 `%APPDATA%\FengChaoRemote\config\ssh_targets.toml`，以 `list_ssh_targets` 实报为准）
- **模板文件**：见 [ssh_targets.example.toml](ssh_targets.example.toml)
- **HostKey 指纹固化文件**：同目录自动原子写入 `ssh_known_hosts.toml`（支持手动 `host_key_sha256` 预置或首次连接 TOFU 固化，文件损坏或指纹变化时均硬拒绝防 MITM）
- **本地路径边界**：`peer_sftp_upload` / `peer_sftp_download` 硬禁止读写 RustDeskMCP 配置目录、`~/.ssh` 及 Windows Startup 目录，防止凭据外泄或指纹篡改
- **只读最小权限建议**：除内置 `mode="readonly"` 白名单护栏外，强烈建议在医院 Linux 上为只读排查配置独立的非 root 只读账号（无 sudo 权限），把生产写操作隔离给显式授权的 `mode="ops"` 账号

### 权限收紧（Windows）

```powershell
icacls "$env:APPDATA\RustDeskMCP\config\ssh_targets.toml" /inheritance:r /grant:r "$($env:USERNAME):(R,W)"
```

## 3. 老现场仅在院内 Xshell 保存密码时的合规迁移

当某医院老现场的 Linux 密码只保存在院内 Windows 的 Xshell 会话里、本机尚未登记时，推荐按以下二选一方式一次性完成接入（**严禁把密码贴进 AI 对话**）：

### 方案 A（推荐）：一次性部署本机免密公钥
1. 在开发本机生成专用运维密钥（若尚无）：
   ```powershell
   ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\id_ed25519_hospital" -C "hospital-ops"
   ```
2. 由人工在院内现有 Xshell 会话中将本机 `id_ed25519_hospital.pub` 追加到目标 Linux 的 `~/.ssh/authorized_keys`（权限 `600`）。
3. 在本机 `%APPDATA%\RustDeskMCP\config\ssh_targets.toml` 中登记该目标并填写 `private_key_path`，无需保存任何明文密码。

### 方案 B（兼容兜底）：人工一次性写入本机受保护配置
1. 由运维人员直接在本机编辑器中将密码写入 `%APPDATA%\RustDeskMCP\config\ssh_targets.toml` 对应 `[[targets]]` 条目并执行上面的 `icacls` 权限收紧。
2. AI 通过 `list_ssh_targets` 只读确认目标已就绪（仅看到 `authType: "password"`），随后即可全程免密调用 `peer_ssh_exec` / `peer_sftp_*`。

## 4. 隧道复用与资源回收

- 底层按 `(peerId, remoteHost, remotePort)` 自动复用无头 `PORT_FORWARD` 隧道与本地回环端口，零 GUI 弹窗。
- 连接握手失败时立即标脏并回收监听端口；空闲超过 5 分钟自动清理端口映射并在无剩余规则时关闭无头会话，防止端口与僵尸会话泄漏。
