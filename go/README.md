# MyPassword（Go + Viva 桌面版）

使用 Go 原生重写的 MyPassword 桌面客户端，界面基于 [VivaUI](https://vivaui.dev/) 的声明式桌面 UI，不依赖 WebView 或浏览器运行时。

## 兼容性

数据库结构与加密格式与 C# / Rust 版本保持一致，可直接打开已有密码库（例如 `E:\personal\mypassword.db`）：

- 相同 `init.sql` 表结构（`items`、`settings`、`recovery` 等）。
- AES-256-GCM，密文按 `ciphertext || tag` 存储。
- 无填充 URL-safe Base64。
- PBKDF2-HMAC-SHA256，1,000,000 次迭代。
- 错误码沿用 `SCREAMING_SNAKE_CASE`（如 `WRONG_PASSWORD`、`VAULT_LOCKED`）。
- TOTP 使用 RFC 6238 兼容算法。

默认密码库位置为 `~/.mypassword/vault.path` 指向的文件；不存在时使用 `~/mypassword.db`。首次启动可选择已有密码库或新建密码库。

## 已实现

- 密码库定位、新建、解锁、锁定、自动锁定。
- 条目列表、搜索、全部/收藏/回收站筛选、登录/笔记/身份类型筛选。
- 条目详情、复制用户名/密码/TOTP、收藏、移入回收站、恢复、永久删除。
- 新建/编辑登录、笔记、身份条目。
- 密码生成器、TOTP 计算。
- 设置页使用 VivaUI `Accordion` 分组：常规、安全、密码生成器、浏览器扩展、关于。
- 语言（中文/英文）、浅色/深色主题、自动锁定、剪贴板清理、托盘图标设置。
- 系统托盘菜单：打开、锁定、设置、退出；关闭窗口时按设置隐藏到托盘。
- 单实例运行，监听 `127.0.0.1:27432`；重复启动会唤醒已有窗口。
- 浏览器扩展协议：`/info`、`/pair`、`/items/*`、`/totps/*`、`/passkeys/*`、`/vault/unlock`、`/vault/lock`、`/activate`、`/health`。
- 扩展请求使用 `X-Extension-Id`、`X-Extension-Timestamp`、`X-Extension-Signature`（HMAC-SHA256）鉴权，时间窗 30 秒。
- 扩展首次配对会在桌面端弹出批准/拒绝页面；设置页可查看、批准、拒绝或解除配对。
- Passkey 使用 ES256 / P-256，支持 WebAuthn 注册与断言；列表响应会自动移除密码、Passkey 私钥和 TOTP 密钥。

## 构建

要求：

- Go 1.26（`go.mod` 会通过 `GOTOOLCHAIN` 自动获取）。
- Windows 上需要 cgo 与 MinGW-w64（`gcc` 在 `PATH` 中）。

```powershell
cd go
$env:CGO_ENABLED = "1"
$env:CC = "gcc"
go build -ldflags="-H=windowsgui" -o mypassword.exe ./cmd/mypassword
```

也可直接运行：

```powershell
.\build.ps1
```

运行测试：

```powershell
go test ./...
```

最终可执行文件为 `go/mypassword.exe`，双击即可启动。

## GitHub Actions 多平台构建

`.github/workflows/release.yml` 已替换原 C# 发布流程，使用 Go 构建以下目标：

| 平台 | 架构 | 产物 |
| --- | --- | --- |
| Windows | amd64 | `MyPassword-windows-amd64-<version>.zip` |
| Linux | amd64 | `MyPassword-linux-amd64-<version>.tar.gz` |
| macOS | amd64 | `MyPassword-macos-amd64-<version>.tar.gz` |
| macOS | arm64 | `MyPassword-macos-arm64-<version>.tar.gz` |

推送任意标签（建议使用 `v1.2.3` 形式）会构建全部目标并创建 GitHub Release；也可以在 Actions 页面手动运行 `Release MyPassword (Go)`，仅生成构建产物。

Windows 使用 MinGW-w64 和 cgo；Linux 使用纯 Go/cgo 关闭构建，运行时动态加载系统 XCB/Pango/Cairo；macOS 在对应架构的 runner 上使用 Xcode clang 与 cgo。

## 当前限制

浏览器扩展的本地协议已实现，以下功能尚未移植：

- OAuth 恢复（`/oauth/*`、Google/Microsoft 登录、恢复密钥写入与 OAuth 解锁）。
- 原版设置页中的在线恢复账号管理。

除 OAuth 恢复外，Chrome 扩展的配对、条目读取/创建/更新、密码复制、TOTP 添加/获取、Passkey 注册/登录和密码库锁定/解锁均可通过 `127.0.0.1:27432` 使用。C# 原版与 `rust/` 参考实现仍保留在仓库中。

## 目录

```text
go/
  cmd/mypassword/       程序入口
  internal/core/        数据库、加密、会话、密码生成、TOTP
  internal/desktop/     VivaUI 页面、状态与托盘/单实例
  build.ps1             Windows 构建脚本
```
