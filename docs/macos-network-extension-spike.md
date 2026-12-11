# macOS Spike: Developer ID, Notarization, and NetworkExtension Migration Plan

**Status:** Design Spike (P1.12)  
**Target:** Evasion v2.x on macOS 13+ (Apple Silicon `arm64` + Intel `x86_64`)

## 1. Current State on macOS (v2)

Evasion v2 runs on macOS using pure-Go system primitives without third-party kernel extensions (kexts):

- **Outbound DPI Desync (IPv4 + IPv6):** `pf` anchor (`com.apple/evasion`) `route-to` → `utun` → Ethernet framing via `/dev/bpf` (`internal/windivert/windivert_darwin.go`).
- **Inbound Observation (`auto_ttl`, `SYN-ACK` MSS, `RST`, 16-KB stall):** Passive read-only `/dev/bpf` with `BIOCSSEESENT=0` and kernel BPF TCP-only filter (`internal/windivert/observe_darwin.go`).
- **DNS Shield & Local DNS Proxy:** `dnsshield` DoH/DoT inside services + loopback UDP/TCP DNS proxy on `127.0.0.1:5353` (`internal/dnsproxy`).
- **Userspace Services:** WARP (WireGuard CPS + MASQUE), BYO-Gateway, and Telegram proxy (`tgproxy` uTLS/WSS) have full parity with Windows.

### Remaining Limitations of `pf`/`utun`/`bpf`
1. Requires root privileges (`sudo` / `osascript` elevation) for `pfctl`, `utun`, and `/dev/bpf`.
2. Works only when the default route is on Ethernet/Wi-Fi (`DLT_EN10MB`); cannot run transparently over cellular/PPP/third-party VPN interfaces without manual routing.
3. No per-process transparent TCP/UDP interception (required for Game Proxy and zero-PAC transparent site reserve).
4. Auto-updates on macOS are intentionally kept **disabled (`planned`)** until `.app` bundles are signed with an Apple Developer ID certificate and notarized (unsigned updates trigger Gatekeeper quarantine blocks).

---

## 2. Signing & Notarization Prerequisites (Gate for macOS Auto-Updates)

Before enabling macOS auto-updates in `ui/update.go`:

1. **Apple Developer Program Membership** (Organization or Individual) with:
   - `Developer ID Application` certificate (exported as `.p12` into CI secret `MACOS_CERT_P12`).
   - App Store Connect API Key (`.p8`, Key ID, Issuer ID) for `xcrun notarytool`.
2. **Hardened Runtime & Entitlements (`ui/build/darwin/entitlements.plist`):**
   - `com.apple.security.cs.allow-jit` (WebKit/WKWebView if needed; verify whether strictly required).
   - `com.apple.security.network.client` + `com.apple.security.network.server`.
   - For future NetworkExtension: `com.apple.developer.networking.networkextension` (`app-proxy-provider`, `packet-tunnel-provider`, `content-filter-provider`) + `com.apple.developer.system-extension.install`.
3. **CI Pipeline (`macos-latest`):**
   - Build universal binary (`lipo -create` of `arm64` + `amd64`) for both `Evasion.app` and embedded `evasion` engine binary.
   - Sign inner engine binary first (`codesign --force --options runtime --timestamp --sign "Developer ID Application: ..."`), then sign `Evasion.app` with `--deep` avoided (sign inside-out).
   - Submit `.zip`/`.dmg` to `xcrun notarytool submit --wait`, then `xcrun stapler staple Evasion.app`.
   - Generate Ed25519 update signature (`ui/cmd/sign-update`) matching the Windows trust model.

---

## 3. NetworkExtension Architecture Plan

To reach full parity with Windows WinDivert + `tcpredirect` + `gameproxy` without root `pfctl` hacks:

### Option A — `NETransparentProxyProvider` (Recommended for Transparent Reserve & Game Proxy)
- **Role:** Intercepts outbound TCP/UDP flows (`NENetworkRule` scoped strictly to target ports/domains/apps — never catch-all!) directly in macOS's network stack.
- **Advantages:**
  - Receives `NEAppProxyTCPFlow` / `NEAppProxyUDPFlow` with **process audit token** (real per-process ownership for Game Proxy, zero `GetExtendedTcpTable`/lsof polling).
  - Transparently redirects reserve domains (YouTube / Instagram / Threads) into WARP / BYO without touching macOS System Preferences PAC.
  - Coexists cleanly with Wi-Fi, Ethernet, Thunderbolt, and mobile hotspot tethering.
- **Bridge to Go engine:** Thin Swift System Extension (`EvasionNetExt.systemextension`) forwards matched flows over a local Unix domain socket (or embedded `cgo` Go static library `libevasion.a` built with `-buildmode=c-archive`) into `evasion`'s existing `tunnel.TunnelDialer` and `tcpredirect` SNI router.

### Option B — `NEPacketTunnelProvider` (If Raw L3 Packet Desync Must Replace `pf`/`utun`)
- Note: `NEPacketTunnelProvider` owns a system VPN slot in macOS Network settings (which conflicts if the user already runs another VPN).
- **Recommendation:** Keep lightweight `pf`/`utun`/`bpf` for raw packet DPI desync (or invoke `NETransparentProxyProvider` + `socketexec` TLS-record split for userspace bypass), and use `NETransparentProxyProvider` specifically for transparent site reserve + per-process Game Proxy so Evasion never occupies macOS's single VPN slot.

## 4. Phased Rollout Checklist
- [ ] Acquire Apple Developer ID + configure CI `codesign` & `notarytool` stapling.
- [ ] Re-enable macOS auto-updater in `ui/update.go` gated on verified Ed25519 + notarized `.dmg`/`.zip`.
- [ ] Prototype Swift `OSSystemExtensionRequest` host + `NETransparentProxyProvider` talking to Go `libevasion.a`.
- [ ] Switch macOS `transparent_reserve` and `game_proxy` rows in `platforminfo/matrix.go` from `planned`/`unsupported` to `supported`.
