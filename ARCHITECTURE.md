# Tor Control architecture

## Overview

```
UI (egui, main.rs)  <--commands/views-->  Controller worker (controller.rs)
                                              |-- Tor (tor.rs): bundled tor.exe, -f torrc
                                              |-- Psiphon (psiphon.rs): bundled console client
                                              |-- Mihomo engine (engine.rs): bundled mihomo.exe
                                              |-- Kill switch (killswitch.rs): dynamic WFP session
                                              |-- Settings/state/stats (settings.rs, state.rs, stats.rs)
                                              |-- Usage table (usage.rs)
                                              |-- Tray (tray.rs), admin helpers (admin.rs)
Updater (update.rs) <--status/events-->  UI header icon + update modal
```

`controller.rs` owns all processes and network protection on one background thread. The UI only
sends commands and renders snapshots. `AppConfig` (`config.rs`) resolves bundled runtime paths
relative to the executable first and falls back to legacy machine-wide paths only if the bundled
copy is absent or a test override is set.

`update.rs` is independent of the controller: it performs GitHub API checks and Setup downloads on
worker threads and reports `UpdateEvent`s to the UI. The installer file is only handed to the
helper after size, `MZ` header and SHA-256 verification.

## Portable runtime resolution

* `mihomo.exe`, `tor\tor.exe`, `tor\geoip`, `tor\geoip6`, `tor\pluggable_transports\` and
  `psiphon\psiphon-windows-amd64.exe` are copied next to the built exe by `build.rs` from the
  checked-in `vendor\` tree and shipped in `dist\TorControl-portable` and in the Setup
  executable. The installed layout (`C:\Program Files\TorControl`) is identical, so binaries are
  resolved relative to `tor-control.exe` in both forms.
* When the bundled Tor is present (or no legacy torrc exists), `config.rs` writes
  `%APPDATA%\TorControl\torrc-portable.conf` on each launch:
  * `DataDirectory` / app log live under `%APPDATA%\TorControl\tor\` (created on demand);
  * `GeoIPFile` / `GeoIPv6File` point at the bundled Tor folder;
  * `SocksPort 127.0.0.1:<port>` (default 19060, test override `TOR_CONTROL_SOCKS_PORT`);
  * `tor\torrc-extra.conf` is appended if present.
  Tor's notice log path is passed via `--Log "notice file <forward-slash path>"` on the command
  line because Tor's `Log` directive does not accept quoted paths with spaces.
* State remains per-user under `%APPDATA%\TorControl\` (`settings.json`, `state.json`,
  `traffic.json`, `mihomo\`, `psiphon-data\`, `psiphon.log`, `tor\`).
* The release build uses static CRT (`.cargo/config.toml`), so no VC++ redistributable is needed.

## Tunnel lifecycle

1. `enable_tunnel` requires Tor connected and a successful SOCKS handshake.
2. The controller samples the sing-tun firewall-rule policy **before** arming protection.
3. `KillSwitch::arm(mihomo_exe)` opens a dynamic WFP session (no persistent filters): default
   BLOCK at `ALE_AUTH_CONNECT_V4/V6` for all outbound traffic, with permits for the Mihomo app,
   loopback, DHCP and (once known) the TUN interface LUID. `luid_for_alias` requires
   `OperStatus == IfOperStatusUp` so removed adapters left behind by Wintun cannot satisfy checks.
4. `Engine::spawn` starts Mihomo with TUN adapter `TorControl`, config inside its `-d` home dir
   (`%APPDATA%\TorControl\mihomo\home\config.yaml`) so `PUT /configs?force=true` reloads pass
   Mihomo's `IsSafePath` check. As soon as the TUN adapter appears, the engine installs its LUID
   permit in the kill switch — before REST readiness or firewall work.
5. New engines always start on the **Tor** egress. If Psiphon is enabled in settings, Psiphon is
   started **after** TUN is up and Tor is the active egress; the egress switches to Psiphon only
   after a SOCKS probe through Psiphon's local port succeeds (`progress_psiphon_switch`). Starting
   Psiphon before TUN was observed to break its Tor-carried session when TUN routes came up.
6. On success the controller keeps the sing-tun auto-created inbound rule while TUN is active
   (removing it breaks new TUN flows). Error paths and `Engine::stop` remove that rule if it did
   not pre-exist. The engine records `auto_rule_preexisting` in state.

## Reloads and switching

* Rule/settings changes rewrite the generated YAML and call `PUT /configs?force=true`; the engine
  PID stays unchanged. After reload the controller refreshes the TUN LUID permit in the kill
  switch.
* Region changes switch egress to Tor first, restart Psiphon with the new region, and switch to
  Psiphon only after readiness.
* Disabling Psiphon stops it, reloads rules (UDP reject restored) and selects Tor.

## Failure handling

* **Tor outage under tunnel**: the tunnel and kill switch stay on and proxied traffic fails closed;
  no DIRECT fallback. Starting/restarting Tor via the circle recovers proxied traffic while the
  engine PID remains unchanged.
* **Engine crash while tunnel on**: health check detects the dead engine/TUN, the kill switch stays
  armed, and the engine is restarted automatically (after a short delay). The new engine boots on
  the Tor egress; if Psiphon was enabled it is stopped and respawned under the new TUN and selected
  only after readiness (the pre-crash Psiphon tunnel was carried over the old TUN and is stale).
  While the engine is absent, Psiphon supervision is deferred.
* **Psiphon crash**: detected via child exit or executable check; it is restarted over Tor under
  the existing TUN (up to `PSIPHON_MAX_RESTART_ATTEMPTS`, then the tunnel is disabled). Egress
  remains Psiphon during the gap so connections fail closed (no silent DIRECT fallback) until the
  new tunnel is ready; engine PID unchanged.
* **App hard-kill / relaunch**: `state.json` holds PID/port/secret for the owned engine, Tor and
  Psiphon. On launch the controller proves engine ownership via its authenticated API, re-arms the
  kill switch and TUN permit before marking the engine active, and adopts Tor/Psiphon only after
  verifying PIDs and (for Psiphon) its SOCKS handshake. A process with our configured image whose
  ownership cannot be proven is left untouched and reported.
* **App exit / explicit tunnel off**: engine stops, then the dynamic WFP session closes, restoring
  direct networking; owned Psiphon and Tor are stopped; owned processes only.
* **Stats**: Mihomo `/connections` cumulative `downloadTotal`/`uploadTotal` are polled; deltas are
  accumulated in `TorControl`'s counters and periodically persisted to `traffic.json`. Counter
  resets on a restarted engine are handled by adding the new total; app restarts reload persisted
  totals.

## Routing rules

Order: blocked domains -> REJECT; direct domains -> DIRECT; excluded apps -> DIRECT; local/private
CIDRs + loopback -> DIRECT; internal processes -> DIRECT; `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT`
(QUIC, always, in both Tor-only and Psiphon modes); `NETWORK,UDP,REJECT` when Psiphon is off;
`tor_apps` -> Egress; `MATCH,Egress` or `MATCH,DIRECT` per `default_tunnel`. Mihomo config omits
GEOIP/GEOSITE rules so it never downloads Geo databases at runtime.

The controller polls LAN share clients every 2 seconds and probes the exit IP every 40 seconds
(home/residential egress checks). `usage.rs` summarises Mihomo connection totals for the home Usage
table. Settings migrations seed expanded default block/direct lists exactly once via
`seeded_domestic_defaults_v2` / `seeded_ad_defaults_v2`, so later user edits are never overwritten.

## Self-update and distribution

1. The UI checks GitHub's `releases/latest` 2 seconds after startup and every 6 hours (1 hour after
   a failure), only while no update action is in progress. Network access uses WinINet
   (`InternetOpenUrlW`) with https-only validation, timeouts and the system proxy configuration
   (`TOR_CONTROL_UPDATE_DIRECT` forces direct access for tests).
2. A release is offered only when it is neither draft nor prerelease, its tag is semver-newer than
   `CARGO_PKG_VERSION`, and it has a `TorControl-Setup*.exe` asset with a `sha256:` digest.
3. The header's left icon turns yellow with a badge dot and version pill; clicking opens the
   update modal. Confirming downloads to `%LOCALAPPDATA%\Temp\TorControl\update\<name>.part` with a
   25 s receive timeout. Failed transfers resume with `Range` from the bytes already on disk
   (restarting from zero if the server ignores the range) and retry up to a stall limit.
4. After the full size arrives, the `.part` file must start with `MZ` and match the release asset's
   SHA-256 (pure-Rust SHA-256 implementation in `update.rs`). Only then is it renamed to
   `<name>.exe` and the `.part` file removed on any failure.
5. On success the UI starts a detached hidden PowerShell helper (`run-update-<pid>.ps1`), then
   shuts the app down through the normal `initiate_shutdown()` path (engine stopped, kill switch
   closed, Tor/Psiphon stopped, tray removed) and closes the window. The helper waits up to 45 s
   for the PID to exit (force-stopping it if necessary), runs the verified Setup with
   `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /RELAUNCH=1`, and deletes itself.
6. `installer\TorControl.iss` (Inno Setup 6) installs per machine to `{autopf}\TorControl`, creates
   Start Menu and optional desktop shortcuts, registers the uninstaller, and uses the
   `/RELAUNCH=1` entry to start the freshly installed app after a silent update. It never removes
   per-user state in `%APPDATA%\TorControl` on uninstall.
7. `package.ps1` builds the app, the clean portable folder/zip, the Setup executable and
   `dist\SHA256SUMS.txt`. GitHub renders the UTF-8 release notes and computes asset digests that
   the updater relies on.
