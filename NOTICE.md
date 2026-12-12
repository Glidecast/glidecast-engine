# Notices

The Glidecast engine is free software under the GNU General Public License, version 3 or later
(see LICENSE). It is the program that the Glidecast app for Android TV runs to receive AirPlay;
this repository is its complete source, as shipped in each app release (one tag per release).

## Based on

| Component | Path | Licence | Source |
|---|---|---|---|
| UxPlay (lib/) | src/uxplay | GPL-3.0-or-later; some files LGPL-2.1-or-later (headers in each file) | https://github.com/FDH2/UxPlay, commit 248d3c270addc999dca151b765c7ba4868627d46 (2026-12-09) |
| playfair (FairPlay) | src/uxplay/playfair | GPL-3.0 | from UxPlay |
| fairplay_v2 | src/uxplay/fairplay_v2 | LGPL-2.1-or-later | from UxPlay |
| llhttp | src/uxplay/llhttp | MIT | from UxPlay |
| pair_ap | src/uxplay/pair_ap | MIT | https://github.com/ejurgensen/pair_ap, commit 77b29bd726b34466ecbbafad000faf52d928c255 |
| libplist 2.8.1 (static) | built by build-deps.sh | LGPL-2.1-or-later | https://github.com/libimobiledevice/libplist |
| OpenSSL 3.5.10 libcrypto (static) | built by build-deps.sh | Apache-2.0 | https://github.com/openssl/openssl |

UxPlay itself builds on RPiPlay and on Juho Vähä-Herttua's shairplay; their copyright notices are
kept in the source files.

## Modifications

Modified by Glidecast in 2026. Relative to the UxPlay commit above:

- New: `src/engine_main.c` (the program: socket protocol, callbacks), `src/proto.h` (message
  format, MIT), `src/dnssd_android.c/.h` (DNS-SD records handed to the front end),
  `src/uxplay/gc_access.h`, `gc_command.h`, `gc_hk.h`, `gc_raop1.h` (access control,
  AirPlay 2 pairing, remote commands, AirPlay 1 audio), `src/uxplay/pair_ap` (added).
- Changed: crypto.c/.h, fcup_request.h, http_handlers.h, httpd.c/.h, mirror_buffer.c/.h,
  pairing.c/.h, raop.c, raop_buffer.c/.h, raop_handlers.h, raop_rtp.c, raop_rtp_mirror.c.
- pair_ap: libsodium replaced by OpenSSL (sodium_compat.h), client mode removed, server key
  supplied by the caller (see src/uxplay/pair_ap/UPSTREAM.txt).
- Not included: UxPlay's mdnsd/dns_sd backends (replaced by dnssd_android.c).
