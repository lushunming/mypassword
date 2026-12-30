<p align="center">
  <img src="logo.png" width="128" alt="MyPassword logo">
</p>

# MyPassword

Open source desktop password manager.

fork from https://github.com/michaelliao/mypassword, rebuilt in Rust with [CPUI](https://cpui.io/)
![screenshot](docs/assets/images/screenshot.png)

## Features

- Local-first vault - all data stays on your machine, encrypted at rest.
- Manage logins, secure notes, and identities, with favorites and trash.
- Auto-lock after inactivity to protect the in-memory encryption key.
- Chrome extension integration via a local HTTP endpoint (`http://127.0.0.1:27432`).
- Cross-platform native packages for Windows, macOS, and Linux (NSIS/MSI, .app/.dmg, .deb/AppImage), built by cargo-packager in GitHub Actions. See [rust/README.md](rust/README.md#打包分发).

## License

Released under the [GNU General Public License v3.0](LICENSE).

**No warranty.** This software is provided "as is", without warranty of any kind, express or implied. The authors and copyright holders make **no guarantee** regarding its security, reliability, or fitness for any particular purpose, and accept no liability for any data loss or damage arising from its use. Use at your own risk.
