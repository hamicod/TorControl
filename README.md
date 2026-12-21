# Tor Control

> **فارسی:** رابط برنامه دو زبانه است؛ برای تغییر زبان، روی آیکن چرخ‌دنده (تنظیمات) کلیک کنید و در
> بالای پنجره گزینه **فارسی** را بزنید. بسته پرتابل آماده (ویندوز ۱۰/۱۱ ۶۴ بیتی) در بخش
> [Releases](https://github.com/hamicod/TorControl/releases) قابل دانلود است.

A portable Windows desktop app (Rust + egui) that runs a fail-closed Mihomo TUN tunnel whose
upstream is **Tor**, optionally with a **Psiphon-over-Tor** egress. The portable release bundles
Tor, Psiphon, Mihomo and all required runtime files, so it works on a fresh Windows 10/11 x64
machine without installing anything else.

## Quick start (portable folder)

1. Copy the whole `TorControl-portable` folder (or unzip `TorControl-portable.zip`) to the target
   machine. Do not copy only the exe.
2. Run `tor-control.exe`; accept the UAC prompt (the TUN engine and kill switch need administrator
   rights).
3. Click the large circle to start the bundled Tor. Wait until it shows **Tor Connected**.
4. Turn on **Tunnel Engine**. The Mihomo TUN adapter comes up on the **Tor egress** first; if
   Psiphon is enabled (default), Psiphon starts under the tunnel and the egress switches to
   Psiphon only after Psiphon proves ready. Traffic stays on Tor until then.
5. Use the gear icon for routing rules (apps, domains, default policy). Changes are saved and
   applied live without restarting the engine.

The folder contains `tor-control.exe`, `mihomo.exe`, `tor\` (Tor + GeoIP + pluggable transports),
`psiphon\psiphon-windows-amd64.exe`, `licenses\`, `THIRD_PARTY_NOTICES.md` and
`README-PORTABLE.md`. See `README-PORTABLE.md` for paths and requirements.

## UI

* **Status circle**: start/stop Tor (owned or external). Owned Tor is stopped gracefully via its
  control port; an external verified Tor can be stopped only after checking its executable and
  SOCKS-port ownership. Stopping Tor while the tunnel is on turns the tunnel off first (explicit
  user intent).
* **Tunnel Engine**: enables/disables the Mihomo TUN engine and the fail-closed WFP kill switch.
* **Psiphon panel**: on/off switch for Psiphon over Tor; the pill opens the country selector
  (regions are discovered from Psiphon notices and persisted).
* **Traffic strip**: live download/upload speed and persistent volume totals (`traffic.json`),
  accumulated from Mihomo `/connections` totals; survive engine restarts and app restarts; only
  the reset button clears them.
* **Language**: the Settings header has an `EN | فارسی` toggle; the UI, tray menu/tooltips,
  status labels and common notices switch between English and Persian, and the choice is saved
  as `"language"` in `settings.json`.
* **Settings (gear)**: tabs for Apps (excluded apps, `tor_apps`), Domains (direct, block) and
  General (default policy Tunnel/Direct).
* **Tray**: minimize hides to tray; double-click restores; tray menu has Tor on/off, Tunnel/Proxy,
  Psiphon and Exit (full cleanup). Window is resizable and UI scales proportionally.

## Routing order

Generated Mihomo rules, in order:

1. `block_domains` -> `REJECT`
2. `direct_domains` -> `DIRECT`
3. excluded apps -> `DIRECT`
4. local/private CIDRs + loopback -> `DIRECT`
5. internal processes (`tor-control.exe`, Tor, Psiphon, etc.) -> `DIRECT`
6. `NETWORK,UDP,REJECT` when Psiphon is disabled (Tor-only mode rejects UDP)
7. `tor_apps` -> `Egress`
8. `MATCH,Egress` or `MATCH,DIRECT` according to the default policy

The TUN adapter is `TorControl`. Egress is a Mihomo select group with `tor` and `psiphon` members;
switching uses `PUT /proxies/Egress` without restarting the engine.

## Fail-closed behaviour

* A dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`, no persistent filters) is armed **before**
  Mihomo starts. It blocks all IPv4/IPv6 outbound connections in `ALE_AUTH_CONNECT` and permits
  only the Mihomo executable, loopback, DHCP and the TUN interface LUID.
* **Tor outage while tunnel is on**: the tunnel and kill switch stay on; proxied connections fail
  closed until Tor returns (no DIRECT fallback).
* **Engine crash/stop**: the kill switch stays armed; the engine is restarted automatically. The
  new engine always comes up on the **Tor egress**, and Psiphon (if enabled) is restarted under the
  new TUN and selected only after readiness.
* **Psiphon crash**: Psiphon is restarted over Tor under the TUN; proxied traffic fails closed
  while it is unavailable; the engine PID stays unchanged.
* **Explicit tunnel off / app exit**: engine is stopped first, then the kill switch is closed and
  direct networking restored.
* **Firewall rule policy**: sing-tun creates an inbound allow rule for the Mihomo exe while TUN is
  active; it is kept while TUN is active (removing it breaks new TUN connections) and removed on
  engine stop only if it did not pre-exist. The rule state is sampled before the kill switch is
  armed.
* **Adoption**: after an app hard-kill, a relaunch proves ownership of the recorded engine via its
  authenticated API, re-arms the kill switch, and adopts Tor/Psiphon without spawning duplicates.
  Temporary app-owned config is generated under `%APPDATA%\TorControl`, while bundled binaries are
  resolved relative to the executable.

## Portable prerequisites on a fresh Windows machine

* Windows 10/11 x64, administrator account, Windows Firewall and Base Filtering Engine enabled.
* OpenGL-capable graphics drivers for the egui window.
* Nothing else: `tor-control.exe` statically links the C runtime, and Tor/Psiphon/Mihomo plus
  licenses are bundled next to it.
* Optional extra Tor options can be placed in `tor\torrc-extra.conf` next to `tor.exe`; its
  content is appended to the generated torrc (`%APPDATA%\TorControl\torrc-portable.conf`) at
  launch.

## Building

```
cargo build --release
```

`.cargo/config.toml` selects static CRT for `x86_64-pc-windows-msvc`. `build.rs` copies
`mihomo.exe`, `tor\`, `psiphon\`, licenses and notices from `vendor\` next to the built exe.
`target\release` itself is a runnable portable folder (its extra Cargo build files can be ignored);
the clean distributable folder is `dist\TorControl-portable`.

Test-only overrides: `TOR_CONTROL_STATE_DIR`, `TOR_CONTROL_INSTANCE_LOCK_PORT`,
`TOR_CONTROL_SOCKS_PORT`, `TOR_CONTROL_TOR_EXE`, `TOR_CONTROL_TORRC`,
`TOR_CONTROL_PSIPHON_EXE`, `TOR_CONTROL_MIHOMO_EXE`.

## Licensing

TorControl is MIT-licensed. Bundled Mihomo (GPL-3.0), Tor (BSD-3-Clause) and Psiphon console client
(GPL-3.0) are separate executables; license texts and source links are in `THIRD_PARTY_NOTICES.md`
and `licenses\`.
