# Tor Control architecture

## Overview

```
UI (egui, main.rs)  <--commands/views-->  Controller worker (controller.rs)
                                              |-- Tor (tor.rs): bundled tor.exe, -f torrc
                                              |-- Psiphon (psiphon.rs): bundled console client
                                              |-- Mihomo engine (engine.rs): bundled mihomo.exe
                                              |-- Kill switch (killswitch.rs): dynamic WFP session
                                              |-- Settings/state/stats (settings.rs, state.rs, stats.rs)
                                              |-- Tray (tray.rs), admin helpers (admin.rs)
```

`controller.rs` owns all processes and network protection on one background thread. The UI only
sends commands and renders snapshots. `AppConfig` (`config.rs`) resolves bundled runtime paths
relative to the executable first and falls back to legacy machine-wide paths only if the bundled
copy is absent or a test override is set.

## Portable runtime resolution

* `mihomo.exe`, `tor\tor.exe`, `tor\geoip`, `tor\geoip6`, `tor\pluggable_transports\` and
  `psiphon\psiphon-windows-amd64.exe` are copied next to the built exe by `build.rs` from the
  checked-in `vendor\` tree and shipped in `dist\TorControl-portable`.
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
CIDRs + loopback -> DIRECT; internal processes -> DIRECT; `NETWORK,UDP,REJECT` when Psiphon is off;
`tor_apps` -> Egress; `MATCH,Egress` or `MATCH,DIRECT` per `default_tunnel`. Mihomo config omits
GEOIP/GEOSITE rules so it never downloads Geo databases at runtime.
