# MyPassword（Rust + CPUI）

<p align="center">
  <img src="../logo.png" width="128" alt="MyPassword logo">
</p>

使用 Rust 重写并基于 [CPUI](https://cpui.io/) 的原生桌面密码管理器，界面为 CPU 绘制的即时模式 UI，不依赖 WebView。

## 功能

- 打开/创建/解锁本地密码库（默认读取 `~/.mypassword/vault.path`）
- SQLite 密码库结构兼容原版 `init.sql`
- AES-256-GCM（`ciphertext || tag`）
- PBKDF2-HMAC-SHA256，1,000,000 次迭代
- 无填充 URL-safe Base64
- 三栏条目界面：分类导航、搜索列表、条目详情
- 全部/收藏/回收站筛选、收藏、移入回收站、恢复
- 新建/编辑登录、笔记、身份条目
- 复制用户名/密码到系统剪贴板
- 设置页：自动锁定/剪贴板分钟数、托盘选项、修改主密码、密码生成器、关于
- 新建密码库时自动插入示例条目
- 类型筛选（登录/笔记/身份）、条目详情显示 TOTP 验证码并复制
- 登录编辑支持 TOTP 密钥/发行方，身份条目支持护照/身份证/税号/手机/电话/邮编
- 设置页可查看、批准、解除浏览器扩展配对
- 按设置自动锁定和定时清除剪贴板（仅清除仍匹配的复制内容）
- Windows 托盘图标、右键菜单（打开/锁定/设置/退出）与关闭到托盘（基于 `windows-sys`）
- 单实例启动：重复启动唤醒已有窗口；`/activate` 也能恢复并聚焦窗口
- 解锁页和设置页可定位/切换任意密码库路径，并更新 `~/.mypassword/vault.path`
- 浏览器扩展 HTTP 服务（`127.0.0.1:27432`）
  - `/health`、`/activate`
  - `/info`、`/pair`（桌面弹出批准/拒绝页）
  - `/items/list`、`/items/{id}/get`、`/items/create`、`/items/{id}/update`、`/items/{id}/copy`
  - `/totps/add`、`/totps/get`
  - `/passkeys/add`、`/passkeys/login`（ES256 / P-256 WebAuthn）
  - `/vault/unlock`、`/vault/lock`
  - 扩展请求校验 `X-Extension-Id`、`X-Extension-Timestamp`、`X-Extension-Signature`（HMAC-SHA256，30 秒时间窗）
  - CORS 与 OPTIONS 预检；列表返回自动隐藏密码/Passkey 私钥/TOTP 密钥

## 构建

需要 Rust 1.89+。Windows 上 CPUI 使用 MSVC 工具链，并要求已安装 Visual Studio 的“使用 C++ 的桌面开发”组件。

```powershell
cd rust
rustup toolchain install stable-x86_64-pc-windows-msvc
cargo build --release
```

本机生成的最终程序为：

```text
rust/mypassword.exe
```

测试：

```powershell
cargo test
```

## 打包分发

打包使用 [cargo-packager](https://github.com/crabnebula-dev/cargo-packager)（参见 [CPUI 分发文档](https://cpui.io/zh-cn/guides/distribution/)），配置位于 `Cargo.toml` 的 `[package.metadata.packager]`。先安装一次：

```bash
cargo install cargo-packager --locked
```

本机打包（输出到 `rust/dist/`）：

```powershell
# Windows: .exe (NSIS) 和 .msi (WiX)
pwsh -File package.ps1
# 或
cargo packager --release -p mypassword --formats nsis,wix --out-dir dist
```

```bash
# macOS: .app 和 .dmg（package.sh 按系统选择默认格式）
./package.sh              # app,dmg
# Linux: .deb 和 AppImage
./package.sh              # deb,appimage
# 指定格式
./package.sh deb
```

安装包格式必须在对应平台上构建。Linux 包应使用 glibc 2.28 兼容的环境（如 Debian 10 / AlmaLinux 8 容器）构建，否则生成的 deb/AppImage 无法在较旧发行版上启动；`depends` 已列出 CPUI 运行所需的 X11/Wayland 库，CJK 字体（如 `fonts-noto-cjk`）建议在下载页注明。

### GitHub Actions

`.github/workflows/release.yml` 在推送 tag（如 `v0.1.0`）或手动触发时构建 Windows（NSIS + WiX）、macOS（x86_64/aarch64 的 app + dmg）和 Linux（AlmaLinux 8 容器中的 deb + AppImage），并上传各平台便携压缩包，tag 构建会创建 GitHub Release。

可选的签名密钥（在仓库 Secrets 中配置，不配置则生成未签名包）：

- `APPLE_CERTIFICATE`：base64 编码的 Developer ID Application `.p12` 证书
- `APPLE_CERTIFICATE_PASSWORD`：`.p12` 密码
- `APPLE_SIGNING_IDENTITY`：签名身份名称（可从证书自动识别）
- 公证：`APPLE_API_KEY`（Key ID）、`APPLE_API_ISSUER`、`APPLE_API_KEY_P8`（`.p8` 文件内容），或 `APPLE_KEYCHAIN_PROFILE`
- Windows 签名需在 `Cargo.toml` 中配置 `certificate-thumbprint` 或 `sign-command`

## 已验证

- 密码学参考向量测试通过（PBKDF2 与 AES-GCM 输出与参考实现一致）。
- 密码库生命周期、条目创建/更新/逻辑删除/恢复、设置读写测试通过。
- Release 程序启动验证通过，窗口标题为 `MyPassword`。

## 当前限制

本版完成桌面密码库核心和 CPUI 界面，但以下功能尚未移植：

- OAuth 恢复
- WebDAV 备份
- 语言与主题切换
- 跨平台构建仅在 Windows MSVC 上验证；Linux/macOS 打包由 CI 验证

按钮操作、界面和实际加密数据库读写已可用。
