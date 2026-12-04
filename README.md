# dns-blocklist

A single merged blocklist in Adblock DNS format (AdGuard Home / AdGuard DNS / Pi-hole compatible),
built from public lists. Comments and duplicates removed, sorted, UTF-8, LF line endings.

**Main file:** `merged/adguard-hagezi-merged-dns.txt` (~1.32 M rules, ~28.8 MB; lines that a DNS engine cannot use are stripped).

Raw URL (add as a custom DNS blocklist):

    https://raw.githubusercontent.com/IncludeSpecial/dns-blocklist/main/merged/adguard-hagezi-merged-dns.txt

Optional (aggressive) supplement: merged/supplement-superadblocktest.txt (62 rules). It is not part of the main list. Add it only if you want extra coverage for tests such as superadblocktest; it can break Google Tag Manager, Facebook login and consent banners.

    https://raw.githubusercontent.com/IncludeSpecial/dns-blocklist/main/merged/supplement-superadblocktest.txt

The list is a snapshot (see `merged/manifest.json` for source versions, hashes and counts). It is not
updated automatically; rebuild with `fetch-lists.mjs` (download, Node.js) + `merge.py` (merge) + `verify.py` (checks).

## Sources

| List | URL | License |
|---|---|---|
| AdGuard DNS filter | https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt | GPL-3.0 |
| HaGeZi Multi PRO | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt | GPL-3.0 |
| HaGeZi Threat Intelligence Feeds | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt | GPL-3.0 |
| HaGeZi Pop-Up Ads | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt | GPL-3.0 |
| HaGeZi TikTok Tracker | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.txt | GPL-3.0 |
| HaGeZi Xiaomi Tracker | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.xiaomi.txt | GPL-3.0 |
| HaGeZi Samsung Tracker | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt | GPL-3.0 |

All rules come from the upstream projects: AdGuard (https://github.com/AdguardTeam/AdGuardSDNSFilter)
and HaGeZi (https://github.com/hagezi/dns-blocklists). Credit and thanks to their maintainers.
Because the sources are GPL-3.0, this merged derivative is distributed under GPL-3.0 as well (see `NOTICE`).
