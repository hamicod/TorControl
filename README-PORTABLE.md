# TorControl package notes

TorControl is a Windows 10/11 x64 desktop app that runs a fail-closed Mihomo TUN tunnel whose
upstream is **Tor**, optionally with a **Psiphon-over-Tor** egress and a **Residential IP** (home
connection) exit. It is distributed in two forms:

* **Installer** - `TorControl-Setup-<version>.exe` (recommended). Installs the app per machine into
  `C:\Program Files\TorControl` (`{autopf}\TorControl`), creates a Start Menu shortcut, offers an
  optional desktop shortcut, registers an uninstaller, and supports silent self-update.
* **Portable zip** - `TorControl-portable.zip`. Extract it anywhere and run `tor-control.exe`; no
  installer is required. The folder layout is identical to the installed folder.

## Contents

| Path | Purpose |
| --- | --- |
| `tor-control.exe` | Main application (statically linked C runtime; no VC++ redistributable needed) |
| `mihomo.exe` | Bundled Mihomo v1.19.35 TUN routing engine |
| `tor\tor.exe` | Bundled Tor 0.4.9.18 daemon |
| `tor\geoip`, `tor\geoip6` | Tor GeoIP databases used by the generated torrc |
| `tor\pluggable_transports\` | Tor pluggable transports (lyrebird / conjure) for optional extra torrc options |
| `psiphon\psiphon-windows-amd64.exe` | Bundled Psiphon console client (tunneled over Tor) |
| `licenses\` | License texts for Mihomo (`licenses\`), Tor (`licenses\tor\`) and Psiphon (`licenses\psiphon\`) |
| `THIRD_PARTY_NOTICES.md` | Third-party attribution and source links |
| `README-PORTABLE.md` | This document |

## Installing and uninstalling

* Run `TorControl-Setup-<version>.exe` and accept the UAC prompt (per-machine installation needs
  administrator rights). The wizard installs to `{autopf}\TorControl`, which is
  `C:\Program Files\TorControl` on a standard 64-bit Windows installation.
* The installer adds **TorControl** to the Start Menu and creates an optional desktop shortcut
  (unchecked by default). It registers an uninstaller under **Settings > Apps** and can launch the
  app when the wizard finishes.
* Running a newer Setup upgrades the existing installation in place; user settings and state are
  kept.
* Uninstalling removes the program folder and shortcuts only. Per-user data in
  `%APPDATA%\TorControl` (settings, state, logs, traffic totals, Psiphon/Tor data) is intentionally
  left in place so reinstalling keeps your configuration; delete that folder manually if you want a
  clean slate.
* When the app starts it requests administrator rights via UAC (the Mihomo TUN adapter and the
  fail-closed WFP kill switch need them).

## Automatic updates

* The main window's header has an update icon on the left, opposite the settings and help icons.
  It checks the public GitHub Releases feed shortly after startup and every 6 hours (and retries
  after an hour if the check failed).
* When a newer release is available, the icon turns **yellow** with a small **badge dot** and a
  yellow version pill (for example `v0.2.0`). Clicking it opens a confirmation dialog showing the
  current and new version, download size, and release notes.
* After you confirm, the Setup executable is downloaded to
  `%LOCALAPPDATA%\Temp\TorControl\update` (interrupted transfers resume from the bytes already on
  disk). The file is accepted only if its size, Windows executable header and **SHA-256 digest**
  match the GitHub release asset. It is never run otherwise.
* Once verified, the app shuts down cleanly (tunnel stopped, kill switch released, Tor/Psiphon
  stopped) and a hidden helper waits for the app to exit, then runs the installer silently into the
  same installation folder (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS
  /RELAUNCH=1`) and relaunches TorControl.
* A portable copy without an installed Setup can still use the same update flow: the silent
  installer installs the new version into `C:\Program Files\TorControl` and launches it from there.
* Manual updates work the same way: download and run the latest `TorControl-Setup-<version>.exe`.

## Requirements on a fresh Windows machine

* Windows 10 or 11, x64.
* An administrator account (the app asks for elevation via UAC on start; the Mihomo TUN adapter
  and the fail-closed WFP kill switch need administrator rights).
* Windows Firewall and the Base Filtering Engine (WFP) service enabled - both are on by default in
  a fresh Windows installation.
* OpenGL-capable graphics drivers for the egui window.
* Internet access for Tor bootstrap, the Psiphon-over-Tor tunnel and update checks.

No Tor, Psiphon, VC++ runtime, .NET, WebView2 or other package needs to be installed separately.

## Language

The Settings header has an `EN | فارسی` toggle. Persian (Farsi) localizes the main screen,
settings tabs, tray menu/tooltips, status labels and common notices; the choice is saved in
`%APPDATA%\TorControl\settings.json` as `"language": "fa"` (or `"en"`). The installer wizard itself
is in English.

## Paths and state

* All writable state is stored per user in `%APPDATA%\TorControl\`:
  `settings.json`, `state.json`, `traffic.json`, `mihomo\`, `psiphon-data\`, `psiphon.log`,
  and the generated portable Tor configuration `torrc-portable.conf` plus its `tor\` data/log.
* The bundled `tor.exe`, `psiphon\psiphon-windows-amd64.exe` and `mihomo.exe` are resolved
  relative to `tor-control.exe` (for an installed copy: inside `C:\Program Files\TorControl`). The
  old machine-wide paths remain only as a fallback when a bundled copy is missing.
* The generated torrc uses the bundled GeoIP files and a per-user `DataDirectory`/log, so it does
  not depend on any pre-existing `C:\NetworkAudit\...` installation.
* Optional extra Tor options (for example `Bridge` lines) can be added in `tor\torrc-extra.conf`
  next to `tor.exe`; its content is appended to the generated torrc at launch. For an installed
  copy that file lives in `C:\Program Files\TorControl\tor\torrc-extra.conf` and needs
  administrator rights to edit. For obfs4 bridges, point `ClientTransportPlugin` at the bundled
  `tor\pluggable_transports\lyrebird.exe` using an absolute path.
* Update downloads and helper scripts live in `%LOCALAPPDATA%\Temp\TorControl\update`; verified
  installers are reused from there.

## Test-only environment overrides

For isolated testing next to an existing installation, the app still accepts:
`TOR_CONTROL_STATE_DIR`, `TOR_CONTROL_INSTANCE_LOCK_PORT`, `TOR_CONTROL_SOCKS_PORT`,
`TOR_CONTROL_TOR_EXE`, `TOR_CONTROL_TORRC`, `TOR_CONTROL_PSIPHON_EXE`,
`TOR_CONTROL_MIHOMO_EXE`.
These overrides are forwarded to the elevated process when the app relaunches itself as
administrator (UAC), so an isolated test instance never touches `%APPDATA%\TorControl`.
Normal use does not need any of these.

The updater additionally understands `TOR_CONTROL_UPDATE_DIRECT` (bypass the system proxy
configuration for update requests) and `TOR_CONTROL_UPDATE_DEBUG` (print updater diagnostics to
standard error). Neither is needed in normal use.

## Licensing

TorControl is MIT-licensed. Tor is BSD-3-Clause; Mihomo is GPL-3.0; the Psiphon client is
GPL-3.0. See `THIRD_PARTY_NOTICES.md` and the `licenses\` folder for details and source links.
