# veil-core

Unified, lightweight Rust VPN & proxy core powering [Veil](https://github.com/The-Veil-Foundation/veil-macos) (~5.3 MB binary, single-threaded Tokio runtime, zero idle wakeups).

> **Upstream attribution / Авторство:**
> Based on `core/` from **[yzewe/ryNet](https://github.com/yzewe/ryNet)** by **[@yzewe](https://github.com/yzewe)**
> (commit [`72ce6b8`](https://github.com/yzewe/ryNet/commit/72ce6b8), `v1.25.0`, 2026-12-25).
> Licensed under **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** — see [LICENSE](LICENSE).

---

## What `veil-core` adds on top of `ryNet core`

- **`veil-core` CLI binary** (`rv-desktop/src/veil_core.rs`): `version`, `run -c <config.json>`, `ping -c <ping.json>`, and a loopback Clash-compatible Control API (`/version`, `/proxies`, `PUT /proxies/proxy` hot-swap, `/traffic`, `/connections`).
- **Native macOS TUN (`utun`) & Darwin `libproc` per-process routing** (`tun_macos.rs`, `owner_macos.rs`): split-default routes, `-ifscope` physical interface protection (`IP_BOUND_IF`/`IPV6_BOUND_IF`), DNS save/restore with upstream DNS caching.
- **Native outbounds for TUIC v5, AnyTLS, WireGuard, and Yggdrasil** (enabled by default in `rv-core` and individually toggleable via Cargo features `tuic`, `anytls`, `wireguard`, `yggdrasil`):
  - **TUIC v5** (`rv-core/src/outbound/tuic.rs`): QUIC (`quinn`), TLS keying material exporter (`Authenticate`), TCP `Connect`, UDP `native` (with fragmentation/reassembly) and `quic` relay modes, `Dissociate`.
  - **AnyTLS** (`rv-core/src/outbound/anytls.rs`): TLS/REALITY multiplexed stream framing (`SYN`/`PSH`/`FIN`/`SETTINGS`/`SYNACK`/`HEART_*`) and UoT v2 UDP.
  - **WireGuard** (`rv-core/src/outbound/wireguard.rs`): pure-Rust Noise_IKpsk2 (`x25519-dalek` + `blake2` + `ring` ChaCha20-Poly1305 + PSK + `reserved` bytes + keepalive/rekey) over an embedded `smoltcp` userspace IP stack.
  - **Yggdrasil v0.5** (`rv-core/src/outbound/yggdrasil.rs`): native Ironwood mesh (`tcp`/`tls`/`ws`/`wss`/`quic` peers, `200::/7` via `smoltcp`, `dialerProxy` chaining).
- **On-demand streaming `geosite.dat` / `geoip.dat` loading** (`rv_core::geodat::load_dat_dir`): decodes only the categories/countries referenced by active rules from `geo_dir`.
- **Low-memory / router profile (`low-memory` feature)**: reduces non-zero-copy TCP relay pipe buffers from `64 KiB` (desktop) to `16 KiB` (automatically enabled on iOS and Android), and `--no-default-features` strips `smoltcp`, `petrified`, `yggdrasil-proto`, `hex`, and the optional native outbounds.

## Supported Protocols

| Protocol | TCP | UDP |
|---|---|---|
| VLESS + REALITY / TLS + Vision / PQ (`mlkem768x25519plus`) | yes | XUDP |
| VLESS + XHTTP / gRPC (gun, multi) / WebSocket / HTTPUpgrade | yes | XUDP |
| VMess AEAD + TCP / TLS / gRPC / WebSocket / HTTPUpgrade / XHTTP | yes | XUDP |
| Trojan + TLS | yes | yes |
| Shadowsocks (AEAD & 2022) | yes | yes |
| Hysteria2 (QUIC, HTTP/3 auth, Salamander, BBR/Brutal, port hopping) | yes | datagrams with fragmentation |
| TUIC v5 (QUIC, BBR/NewReno) | yes | native (fragmented) & QUIC streams |
| AnyTLS (TLS / REALITY, multiplexed streams) | yes | UoT v2 |
| WireGuard (Noise_IKpsk2, PSK, `reserved` bytes, embedded `smoltcp`) | yes | yes |
| Yggdrasil (v0.5 Ironwood, `tcp`/`tls`/`ws`/`wss`/`quic` peers, `200::/7` via `smoltcp`, `dialerProxy`) | yes | yes |
| SOCKS5 / SOCKS4 / SOCKS4a | yes | UDP ASSOCIATE (SOCKS5) |
| HTTP / HTTPS proxy | CONNECT (HTTP/1.1) | — |

## Source port routing

Use `SRC-PORT,40000-40100/42000,DIRECT` in Mihomo rules or `"sourcePort": "40000-40100,42000"` in JSON routing rules.
The desktop config accepts JSON rules in `options.routingRules`, after text `userRules` and before the built-in LAN bypass.
For example, `[{"sourcePort":"40000-40100","network":"udp","outboundTag":"direct"}]` leaves TCP unaffected.
Use `outboundTag` for a named server or `balancerTag` for a group defined in the selected profile.
Ranges include both endpoints. A rule with both source and destination ports requires both to match.

For TUN traffic the source port comes from the original TCP or UDP packet. For local SOCKS5 and HTTP connections
it is the client's port on the connection to Veil Core. This port is often ephemeral, so use process rules when
the goal is to select an application. Internal lookups with no client port skip source-port rules.

## Desktop commands and network events

- `check -c config.json` validates every profile with the same engine builder as `run`. It opens no listeners or tunnel. Optional `options.tune` accepts the core's `chain`, `servers` with `backups`, and `fragment` settings.
- `ping -c ping.json` accepts `items` containing a string `id` and a JSON `profile`. Set `mode` to `tcp`, `icmp`, `proxy` or `proxy_warm`. An explicit `method` of `GET` or `HEAD` overrides the URL fragment. On macOS, supply the physical `interface` and an array of resolver IPs in `dns` while TUN is active. Each result is one JSON line with `id` and `ms`. Stop the child to cancel the batch.
- `countries -c ping.json` returns the exit country for each profile. `speedtest -c ping.json` requires one profile and reports ping in milliseconds and transfer rates in bits per second. Both contact external services through the selected node.
- `mihomo -c rules.txt` translates rule lines into routing rules, warnings and rule-set references. `rule-set -c payload.yaml --behavior ipcidr` converts a rule-set payload. These commands do not import a full YAML proxy configuration.
- On the authenticated loopback API, `GET /health` reports the active engine's failure window. `POST /network-changed` refreshes DNS, resets pools and drops stale connections. `GET /traffic` streams rates and cumulative counters, and `GET /connections` returns a snapshot.
- The macOS helper sets `VEIL_TUN_RECOVERY` to a root-owned file for `run` and invokes `recover` after an abnormal exit. The snapshot contains the previous DNS settings and physical routes.

## Workspace Crates

| Crate | Purpose |
|---|---|
| `rv-config` | Xray JSON, sing-box JSON (including `endpoints`), and share-link parsers (`vless://`, `vmess://`, `trojan://`, `hysteria2://`, `ss://`, `tuic://`, `anytls://`, `wg://`, `wireguard://`, `tg://socks`, `socks://`, `http://`) |
| `rv-tls` | Custom TLS 1.3 client with byte-exact uTLS fingerprints (Chrome, Firefox, Safari, iOS, Edge), REALITY, Vision direct |
| `rv-net` | Happy-eyeballs dialer, `protect()` interface binding, TLS ClientHello fragmentation, direct UDP bootstrap DNS |
| `rv-vless` | VLESS, XTLS Vision, XUDP |
| `rv-xhttp` | XHTTP (`stream-one` / `stream-up` / `packet-up`, xmux) |
| `rv-rules` | Xray routing rules & Mihomo rule engine (`DOMAIN*`, `IP-CIDR*`, `GEO*`, `PROCESS-NAME`, `DST-PORT`, `SRC-PORT`) |
| `rv-tun` | Custom userspace TCP/UDP/DNS TUN stack with zero idle timers (`Stack::User`) + fallback `Stack::System` |
| `rv-core` | All outbounds, transports, routing engine, balancers, parallel ping |
| `rv-stats` | Lock-free / mmap traffic, connection, and DNS counters |
| `rv-host` | Hot-swappable `EngineHandler` bridge between `rv-tun` and `rv-core` |
| `rv-desktop` | `veil-core` runner binary, macOS/Linux/Windows TUN setup, per-process owner lookup, `.dat` geo loader |
| `rv-cli` | Standalone CLI test harness (`describe`, `ping`, `socks`, `udp`) |
| `rv-android` | Android JNI bindings, VPN and hotspot TUN, authenticated HTTP/SOCKS5 sharing |
| `rv-ios` | iOS bindings |

## Build & Run

```bash
# Build the veil-core runner binary (release)
cargo build --release -p rv-desktop --bin veil-core

# Build a slim / low-memory core (e.g. for OpenWrt routers: 16 KiB pipe buffers, no extra protocols/smoltcp)
cargo build --release -p rv-desktop --bin veil-core --no-default-features --features low-memory
cargo build --release -p rv-cli --no-default-features --features low-memory

./target/release/veil-core version
./target/release/veil-core run -c config.json
./target/release/veil-core ping -c ping.json
```

Prebuilt macOS (`darwin-arm64` and `darwin-x86_64`) binaries and Android JNI libraries (`veil-core-android-jniLibs.zip`) with `SHA256SUMS` are published on [GitHub Releases](https://github.com/The-Veil-Foundation/veil-core/releases). CI builds the Android libraries for every push to `main` and every pull request.

### Android

On Linux or macOS, install the Android NDK and the Rust Android targets.
The script finds the NDK through `ANDROID_NDK_HOME`, `ANDROID_NDK_ROOT`, or NDK
30.0.16248370 in the default SDK folder. The default build targets API 24 and
uses 16 KiB ELF segment alignment.

```bash
export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/30.0.16248370"   # macOS: ~/Library/Android/sdk/ndk/...
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
./build-android.sh target/jniLibs arm64-v8a,armeabi-v7a,x86_64
cargo test --locked -p rv-android --features plugins --lib   # Linux host only
```

Package `target/jniLibs/<abi>/librynet.so` in the Android app. Load it with
`System.loadLibrary("rynet")` and preserve the JNI class `dev.yzewe.rynet.core.Native`
and service callbacks when shrinking the app. Android keeps its original
`VpnService` descriptor open until `stop` returns. The Rust worker owns a duplicate.
Serialize calls using the same handle and discard the handle after stopping.

The bindings support profile validation, outbound conversion, traffic totals,
`geoip.dat` and `geosite.dat` lookups, and network changes. `core.log` is written
to `logDir` only when `debugLog` is on; otherwise warnings and errors go to logcat.
Proxy probes default to HEAD and accept `#get=1` for GET. Sharing runs on the active engine.
Pass a private IPv4 address, port and session password with descriptor `-1` for
HTTP/SOCKS5 (user `veil`), a second TUN descriptor for packet forwarding, or
`-2` to stop sharing.

## Benchmark (macOS arm64, loopback SOCKS5 → direct)

| Core | Binary size | Cold start | Idle RAM | Peak RAM | Loopback throughput |
|---|---:|---:|---:|---:|---:|
| **veil-core 0.1.0** | **5.25 MB** | **2.7 ms** | **3.7 MB** | **4.2 MB** | 4,160 MB/s (~33 Gbps) |
| xray 26.11.9 | 31.23 MB | 9.5 ms | 26.4 MB | 30.7 MB | 6,535 MB/s (~52 Gbps) |
| sing-box 1.14.8 | 80.77 MB | 22.9 ms | 40.7 MB | 45.0 MB | 8,642 MB/s (~69 Gbps) |

## License

Licensed under **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** — see [LICENSE](LICENSE).
Original core architecture and protocol implementations © [@yzewe](https://github.com/yzewe) ([ryNet](https://github.com/yzewe/ryNet)).
Third-party dependency notices are listed in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt) (regenerated via `scripts/generate-third-party-licenses.py`).
Brand and logo usage is governed by [TRADEMARKS.md](TRADEMARKS.md).
