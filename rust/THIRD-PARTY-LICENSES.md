# Third-party licenses

MyPassword (Rust + CPUI) is distributed together with this notice. The main
project is licensed under GPL-3.0 (see `LICENSE`). The Rust crates used by the
desktop application are licensed as follows (verify with `cargo-about` before a
formal release):

| Crate | License |
| --- | --- |
| cpui, cpui-render, cpui-icons | Apache-2.0 |
| cpui-desktop (not used in the shipped build) | Apache-2.0 |
| windows-sys, windows-link | MIT OR Apache-2.0 |
| rusqlite, libsqlite3-sys | MIT |
| aes-gcm, aead, cipher | Apache-2.0 OR MIT |
| pbkdf2, hmac, sha2, sha1, digest | Apache-2.0 OR MIT |
| p256, ecdsa, elliptic-curve, pkcs8, der, spki | Apache-2.0 OR MIT |
| rand, getrandom | Apache-2.0 OR MIT |
| base64, data-encoding, hex | MIT OR Apache-2.0 |
| serde, serde_json | Apache-2.0 OR MIT |
| url, idna | MIT OR Apache-2.0 |
| tiny_http, ascii, chunked_transfer, httpdate | MIT OR Apache-2.0 |

CPUI applications use the platform's own fonts and ship no embedded font files.
Run `cargo install --locked cargo-about --features cli` followed by
`cargo about generate about.hbs > THIRD-PARTY-LICENSES.html` to produce the
full generated license text for a release.
