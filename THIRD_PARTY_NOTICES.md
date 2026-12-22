# Third-party notices

TorControl bundles and runs the following third-party components. Their license texts are stored in
`vendor/` and copied next to the built executable (`licenses/` for Mihomo, `licenses/tor/` for Tor
and `licenses/psiphon/` for Psiphon). Both the Setup installer (`C:\Program Files\TorControl`) and
the portable zip ship the same `licenses/` folder and this notice.

## Mihomo (MetaCubeX/mihomo) v1.19.35

* File: `mihomo.exe` (Windows amd64 "compatible" build, `go1.26.12`, tags `with_gvisor`)
* License: GNU General Public License v3.0 — see `vendor/mihomo/licenses/mihomo-LICENSE-GPL-3.0.txt`
* Source: https://github.com/MetaCubeX/mihomo/tree/v1.19.35
* Corresponding source archive: https://github.com/MetaCubeX/mihomo/archive/refs/tags/v1.19.35.tar.gz
  (or the release assets `vendor.tar.gz` / `toolchain.tar.gz` of release v1.19.35)
* Upstream license note: the repository `LICENSE` file at tag v1.19.35 is GPL-3.0 (the GitHub API
  `license` metadata field has been observed to report MIT; the LICENSE file governs).

## sing-tun v0.4.30 (statically linked into Mihomo)

* Copyright (C) 2022 nekohasekai
* License: GNU General Public License v3.0 or later — see
  `vendor/mihomo/licenses/sing-tun-LICENSE-GPL-3.0-or-later.txt`
* Source: https://github.com/MetaCubeX/sing-tun/tree/v0.4.30

## WinTun 0.14.1 (embedded in sing-tun/Mihomo)

* Copyright (C) 2018-2021 WireGuard LLC
* License: GNU General Public License v2.0 — see
  `vendor/mihomo/licenses/wintun-COPYING-GPL-2.0.txt`
* Source: https://git.zx2c4.com/wintun/snapshot/wintun-0.14.1.tar.xz
* The WinTun virtual network adapter driver may already be installed on the system (driver store).
  TorControl does not install or replace the driver itself.

## Other Go dependencies of Mihomo

Mihomo statically links numerous Go modules (see `go.mod` of the v1.19.35 source tree). Their license
notices and corresponding source are part of the Mihomo source archive linked above.

## Geo databases

Mihomo does not embed GeoIP/GeoSite databases in the executable. TorControl generates configurations
without `GEOIP`/`GEOSITE` rules, so Mihomo does not download them at runtime. If GEO rules are ever
enabled in the future, `MetaCubeX/meta-rules-dat` is GPL-3.0 and must be documented/distributed
accordingly.

## Tor 0.4.9.18

* Files: `tor/tor.exe`, `tor/geoip`, `tor/geoip6`, `tor/pluggable_transports/*`
* License: BSD-3-Clause for Tor (3-clause BSD); bundled dependencies (OpenSSL, libevent, zlib,
  lyrebird, conjure) carry their own licenses, listed in `licenses/tor/tor.txt` and the other
  `licenses/tor/*.txt` files.
* Source: https://gitlab.torproject.org/tpo/core/tor/-/tree/tor-0.4.9.18
  (and the corresponding Tor Expert Bundle release for the bundled pluggable transports).

## Psiphon console client

* File: `psiphon/psiphon-windows-amd64.exe`
* License: GNU General Public License v3.0 - see `licenses/psiphon/LICENSE-psiphon.txt`.
  `LICENSE-masterdns.txt` (MIT) is included because the upstream Psiphon package ships it.
* Source: https://github.com/Psiphon-Labs/psiphon-tunnel-core
* The Psiphon client is launched with a generated config whose `UpstreamProxyURL` points at the
  bundled Tor's local SOCKS port, so Psiphon traffic is carried over Tor.

## GPL obligations when distributing builds of TorControl

The TorControl source code is MIT-licensed. `mihomo.exe` and
`psiphon/psiphon-windows-amd64.exe` are separate executables aggregated with TorControl and are
licensed under GPL-3.0. Distributing a build that includes them requires:

1. shipping the GPL-3.0 license text and copyright notices (done in `licenses/` and
   `licenses/psiphon/`);
2. providing the complete corresponding source code of Mihomo v1.19.35 (including the embedded
   sing-tun / WinTun and Go dependency sources) and of the bundled Psiphon client, or a valid
   written offer to provide it, as required by GPL-3.0 §6 (links above; for a formal distribution,
   keep the source archives or a dated written offer alongside the binaries);
3. not imposing further restrictions on the GPL-covered executables.

This notice is not legal advice; review the distribution form with legal counsel before public
release.
