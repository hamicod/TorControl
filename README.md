# Tor Control

> **فارسی:** رابط برنامه دو زبانه است؛ برای تغییر زبان، روی آیکن چرخ‌دنده (تنظیمات) کلیک کنید و در
> بالای پنجره گزینه **فارسی** را بزنید. نصب‌کنندهٔ ویندوز (Setup) و بستهٔ پرتابل آماده (ویندوز
> ۱۰/۱۱ ۶۴ بیتی) در بخش [Releases](https://github.com/hamicod/TorControl/releases) قابل دانلود
> است. برنامه به‌روزرسانی داخلی هم دارد و نسخهٔ جدید را از همان بخش دریافت و نصب می‌کند.

A Windows desktop app (Rust + egui) that runs a fail-closed Mihomo TUN tunnel whose upstream is
**Tor**, optionally with a **Psiphon-over-Tor** egress or a **Residential IP** (home connection)
exit. Releases bundle Tor, Psiphon, Mihomo and all required runtime files, so it works on a fresh
Windows 10/11 x64 machine without installing anything else.

## Quick start (installer - recommended)

1. Download `TorControl-Setup-<version>.exe` from
   [Releases](https://github.com/hamicod/TorControl/releases) and run it. Accept the UAC prompt:
   the per-machine installer places the app in `C:\Program Files\TorControl`, adds a Start Menu
   shortcut, offers an optional desktop shortcut and registers an uninstaller.
2. Launch **TorControl** from the Start Menu and accept the UAC prompt (the TUN engine and kill
   switch need administrator rights).
3. Click the large circle to start the bundled Tor. Wait until it shows **Tor Connected**.
4. Turn on **Tunnel Engine**. The Mihomo TUN adapter comes up on the **Tor egress** first; if
   Psiphon is enabled (default), Psiphon starts under the tunnel and the egress switches to
   Psiphon only after Psiphon proves ready. Traffic stays on Tor until then.
5. Use the gear icon for settings (apps, domains, general, Home IP, logs); the **?** icon opens the
   in-app help. Changes are saved and applied live without restarting the engine.

Portable alternative: unzip `TorControl-portable.zip` and run `tor-control.exe` from the extracted
folder (do not copy only the exe). The layout is the same as the installed folder; see
`README-PORTABLE.md` for paths, installer/update details and requirements.

## Automatic updates

* A yellow update icon appears in the header on the left, opposite the settings and help icons,
  whenever a newer GitHub release is available. It carries a badge dot and a version pill (for
  example `v0.2.0`); while downloading, the pill shows the progress percentage.
* Clicking the icon opens a confirmation dialog with the current/new version, download size and
  release notes. **Download & install** fetches `TorControl-Setup-<version>.exe` into
  `%LOCALAPPDATA%\Temp\TorControl\update`, resuming interrupted transfers with HTTP Range requests.
* The download is accepted only after its size, `MZ` executable header and **SHA-256 digest**
  (taken from the GitHub release asset metadata) are verified.
* TorControl then shuts down cleanly (engine stopped, kill switch released, Tor/Psiphon stopped),
  and a detached helper waits for the process to exit, runs the Setup silently in its proper
  per-machine folder and relaunches the new version.

## UI

* **Status circle**: start/stop Tor (owned or external). Owned Tor is stopped gracefully via its
  control port; an external verified Tor can be stopped only after checking its executable and
  SOCKS-port ownership. Stopping Tor while the tunnel is on turns the tunnel off first (explicit
  user intent).
* **Tunnel Engine**: enables/disables the Mihomo TUN engine and the fail-closed WFP kill switch.
* **Psiphon panel**: on/off switch for Psiphon over Tor; the pill opens the country selector
  (regions are discovered from Psiphon notices and persisted).
* **Home IP / Residential IP + Share**: half-panels on the main screen. Home IP switches the egress
  to a residential exit and re-probes the exit IP every 40 seconds; Share toggles the LAN proxy on
  or off directly from the main screen (its current `IP:port` is shown in small text, and the
  number of connected devices appears under the Tor status while clients are using it).
* **Traffic strip**: live download/upload speed and persistent volume totals (`traffic.json`).
* **Usage table**: per-connection/usage overview collected from Mihomo's connection stats.
* **Help (`?`)**: scrollable bilingual help covering the tunnel, kill switch, Psiphon, Residential
  IP, LAN sharing and routing rules.
* **Language**: the Settings header has an `EN | فارسی` toggle; the UI, tray menu/tooltips,
  status labels and common notices switch between English and Persian, and the choice is saved
  as `"language"` in `settings.json`.
* **Settings (gear)**: tabs in order Apps (excluded apps, `tor_apps`), Domains (direct, block),
  General (default policy Tunnel/Direct), Home IP (residential proxy credentials/options and LAN
  Share switch), and Logs (Tor, Psiphon and app logs; copy and clear buttons).
* **Tray**: minimize hides to tray; double-click restores; tray menu has Tor on/off, Tunnel/Proxy,
  Psiphon and Exit (full cleanup). Window is resizable and UI scales proportionally.

## Routing order

Generated Mihomo rules, in order:

1. `block_domains` -> `REJECT`
2. `direct_domains` -> `DIRECT`
3. excluded apps -> `DIRECT`
4. local/private CIDRs + loopback -> `DIRECT`
5. internal processes (`tor-control.exe`, Tor, Psiphon, etc., from the editable excluded-apps list)
   -> `DIRECT`
6. QUIC: `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` (always, in both Tor-only and Psiphon modes)
7. `NETWORK,UDP,REJECT` when Psiphon is disabled (Tor-only mode rejects all remaining UDP)
8. `tor_apps` -> `Egress`
9. `MATCH,Egress` or `MATCH,DIRECT` according to the default policy

The TUN adapter is `TorControl`. Egress is a Mihomo select group with `tor` and `psiphon` members;
switching uses `PUT /proxies/Egress` without restarting the engine. The default direct/block domain
lists are seeded with expanded sets (domestic direct domains and ad domains) using one-time
migration flags, so later user removals are preserved.

## Fail-closed behaviour

* A dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`, no persistent filters) is armed **before**
  Mihomo starts. It blocks all IPv4/IPv6 outbound connections in `ALE_AUTH_CONNECT` and permits
  only the Mihomo executable, loopback, DHCP and the TUN interface LUID. It stays armed across app
  restarts and is re-armed on launch after a hard kill.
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
  engine stop only if it did not pre-exist. LAN sharing adds a scoped inbound rule for the chosen
  share port on the Private profile only.
* **Adoption**: after an app hard-kill, a relaunch proves ownership of the recorded engine via its
  authenticated API, re-arms the kill switch, and adopts Tor/Psiphon without spawning duplicates.
  Temporary app-owned config is generated under `%APPDATA%\TorControl`, while bundled binaries are
  resolved relative to the executable.

## Prerequisites on a fresh Windows machine

* Windows 10/11 x64, administrator account, Windows Firewall and Base Filtering Engine enabled.
* OpenGL-capable graphics drivers for the egui window.
* Nothing else: `tor-control.exe` statically links the C runtime, and Tor/Psiphon/Mihomo plus
  licenses are bundled next to it.
* Optional extra Tor options can be placed in `tor\torrc-extra.conf` next to `tor.exe`; its
  content is appended to the generated torrc (`%APPDATA%\TorControl\torrc-portable.conf`) at
  launch.

## Building and packaging

```
cargo build --release
cargo test --release
.\package.ps1
```

`.cargo/config.toml` selects static CRT for `x86_64-pc-windows-msvc`. `build.rs` copies
`mihomo.exe`, `tor\`, `psiphon\`, licenses and notices from `vendor\` next to the built exe.
`package.ps1` builds the release binary and produces:

* `dist\TorControl-portable\` - clean portable/installed folder layout
* `dist\TorControl-portable.zip` - portable download
* `dist\TorControl-Setup-<version>.exe` - Inno Setup installer (needs Inno Setup 6.3+; `ISCC.exe` is
  looked up via `ISCC_EXE`, `PATH`, standard install folders or `-Iscc <path>`; pass
  `-SkipInstaller` to skip it)
* `dist\SHA256SUMS.txt` - SHA-256 of the zip and Setup executable

The installer script is `installer\TorControl.iss` (stable AppId, per-machine
`DefaultDirName={autopf}\TorControl`, Start Menu + optional desktop shortcuts, uninstaller, and a
silent `/RELAUNCH=1` entry used by the updater). Update checks read
`https://api.github.com/repos/hamicod/TorControl/releases/latest`; the release must carry a
`TorControl-Setup-*.exe` asset with a `sha256:` digest (GitHub computes it automatically for
uploaded assets).

Test-only overrides: `TOR_CONTROL_STATE_DIR`, `TOR_CONTROL_INSTANCE_LOCK_PORT`,
`TOR_CONTROL_SOCKS_PORT`, `TOR_CONTROL_TOR_EXE`, `TOR_CONTROL_TORRC`,
`TOR_CONTROL_PSIPHON_EXE`, `TOR_CONTROL_MIHOMO_EXE`, plus updater hooks
`TOR_CONTROL_UPDATE_DIRECT` and `TOR_CONTROL_UPDATE_DEBUG`.

## Licensing

TorControl is MIT-licensed. Bundled Mihomo (GPL-3.0), Tor (BSD-3-Clause) and Psiphon console client
(GPL-3.0) are separate executables; license texts and source links are in `THIRD_PARTY_NOTICES.md`
and `licenses\`.
