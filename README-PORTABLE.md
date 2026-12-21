# Tor Control - portable package

This folder is self-contained: copy the whole folder to any Windows 10/11 x64 machine and run
`tor-control.exe`. No installer is required.

## Contents

| Path | Purpose |
| --- | --- |
| `tor-control.exe` | Main application (statically linked C runtime; no VC++ redistributable needed) |
| `mihomo.exe` | Bundled Mihomo v1.19.35 TUN routing engine |
| `tor\tor.exe` | Bundled Tor 0.4.9.18 daemon |
| `tor\geoip`, `tor\geoip6` | Tor GeoIP databases used by the generated torrc |
| `tor\pluggable_transports\` | Tor pluggable transports (lyrebird / conjure) for optional extra torrc options |
| `psiphon\psiphon-windows-amd64.exe` | Bundled Psiphon console client (tunneled over Tor) |
| `licenses\` | License texts for Mihomo, Tor and Psiphon |
| `THIRD_PARTY_NOTICES.md` | Third-party attribution and source links |

## Requirements on a fresh Windows machine

* Windows 10 or 11, x64.
* An administrator account (the app asks for elevation via UAC on start; the Mihomo TUN adapter
  and the fail-closed WFP kill switch need administrator rights).
* Windows Firewall and the Base Filtering Engine (WFP) service enabled - both are on by default in
  a fresh Windows installation.
* Internet access for Tor bootstrap and the Psiphon-over-Tor tunnel.

No Tor, Psiphon, VC++ runtime, .NET, WebView2 or other package needs to be installed separately.

## Language

The Settings header has an `EN | فارسی` toggle. Persian (Farsi) localizes the main screen,
settings tabs, tray menu/tooltips, status labels and common notices; the choice is saved in
`%APPDATA%\TorControl\settings.json` as `"language": "fa"` (or `"en"`).

## Paths and state

* All writable state is stored per user in `%APPDATA%\TorControl\`:
  `settings.json`, `state.json`, `traffic.json`, `mihomo\`, `psiphon-data\`, `psiphon.log`,
  and the generated portable Tor configuration `torrc-portable.conf` plus its `tor\` data/log.
* The bundled `tor.exe`, `psiphon\psiphon-windows-amd64.exe` and `mihomo.exe` are resolved
  relative to `tor-control.exe`. The old machine-wide paths remain only as a fallback when a
  bundled copy is missing.
* The generated torrc uses the bundled GeoIP files and a per-user `DataDirectory`/log, so it does
  not depend on any pre-existing `C:\NetworkAudit\...` installation.
* Optional extra Tor options (for example `Bridge` lines) can be added in
  `tor\torrc-extra.conf` next to `tor.exe`; its content is appended to the generated torrc at
  launch. For obfs4 bridges, point `ClientTransportPlugin` at the bundled
  `tor\pluggable_transports\lyrebird.exe` using an absolute path.

## Test-only environment overrides

For isolated testing next to an existing installation, the app still accepts:
`TOR_CONTROL_STATE_DIR`, `TOR_CONTROL_INSTANCE_LOCK_PORT`, `TOR_CONTROL_SOCKS_PORT`,
`TOR_CONTROL_TOR_EXE`, `TOR_CONTROL_TORRC`, `TOR_CONTROL_PSIPHON_EXE`,
`TOR_CONTROL_MIHOMO_EXE`.
Normal use does not need any of these.

## Licensing

Tor is BSD-3-Clause; Mihomo is GPL-3.0; the Psiphon client is GPL-3.0. See
`THIRD_PARTY_NOTICES.md` and the `licenses\` folder for details and source links.
