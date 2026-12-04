"""Merge the seven blocklists into one de-duplicated Adblock/DNS list.

- strips every comment, header and blank line
- de-duplicates case-insensitively, keeping the first spelling seen
- sorts the result so re-runs diff cleanly
- writes LF line endings and a trailing newline
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
OUT = HERE / "merged"

SOURCES = [
    ("adguard-filter_1", "AdGuard DNS filter", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"),
    ("hagezi-pro", "HaGeZi Multi PRO", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"),
    ("hagezi-tif", "HaGeZi Threat Intelligence Feeds", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt"),
    ("hagezi-popupads", "HaGeZi Pop-Up Ads", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt"),
    ("hagezi-native-tiktok", "HaGeZi TikTok Tracker", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.txt"),
    ("hagezi-native-xiaomi", "HaGeZi Xiaomi Tracker", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.xiaomi.txt"),
    ("hagezi-native-samsung", "HaGeZi Samsung Tracker", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt"),
]

RE_ANCHORED = re.compile(r"^\|\|[^/^*|$]+\^$")
RE_ANCHOR_NO_CARET = re.compile(r"^\|\|[^/^*|$]+$")
RE_REGEX = re.compile(r"^/.*/$")
RE_EXCEPTION = re.compile(r"^@@")
RE_MODIFIER = re.compile(r"\$[a-z~]+")


def is_comment(s: str) -> bool:
    if not s:
        return True
    if s.startswith(("!", "[", "#")):
        return True
    # an adblock comment can also be a lone "#" line already covered above
    return False


def classify(rule: str) -> str:
    if RE_EXCEPTION.match(rule):
        return "exception"
    if RE_REGEX.match(rule):
        return "regex"
    if RE_ANCHORED.match(rule):
        return "adblock-domain"
    if RE_ANCHOR_NO_CARET.match(rule):
        return "adblock-domain-no-caret"
    if RE_MODIFIER.search(rule) and rule.startswith("||"):
        return "modifier"
    return "wildcard/other"


def domain_of(rule: str) -> str | None:
    m = re.match(r"^\|\|([^/^*|$^]+)\^?$", rule)
    return m.group(1).lower() if m else None


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    seen: dict[str, str] = {}          # lowercased rule -> original rule
    origin: dict[str, list[str]] = {}  # lowercased rule -> sources
    per_source: dict[str, dict] = {}
    total_lines = 0
    dropped = 0

    for key, title, url in SOURCES:
        path = RAW / f"{key}.txt"
        data = path.read_bytes()
        text = data.decode("utf-8-sig", errors="replace")
        lines = text.splitlines()
        total_lines += len(lines)

        rules = 0
        comments = 0
        local_seen: set[str] = set()
        local_dupes = 0
        version = last_modified = None
        for raw in lines:
            s = raw.strip()
            if m := re.match(r"^! Version:\s*(.+)$", s):
                version = m.group(1).strip()
            elif m := re.match(r"^! Last modified:\s*(.+)$", s):
                last_modified = m.group(1).strip()
            if is_comment(s):
                comments += 1
                dropped += 0  # comments are not rules, tracked separately
                continue
            rules += 1
            low = s.lower()
            if low in local_seen:
                local_dupes += 1
            local_seen.add(low)
            if low not in seen:
                seen[low] = s
                origin[low] = [key]
            else:
                origin[low].append(key)

        per_source[key] = {
            "title": title,
            "url": url,
            "version": version,
            "last_modified": last_modified,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "lines": len(lines),
            "comments_removed": comments,
            "rules": rules,
            "unique_rules": len(local_seen),
            "internal_duplicates": local_dupes,
        }

    merged = sorted(seen.values(), key=lambda r: (r.lower(), r))
    syntax = Counter(classify(r) for r in merged)

    # Rules a DNS blocker can actually load: anchored ||host^ form (wildcards
    # allowed, optional modifiers).  Drops AdGuard regex rules, path fragments
    # and other leftovers that DNS filtering engines reject as unsupported.
    dns_ok = re.compile(r"^(@@)?\|\|[^/|$#]+\^?(\$[a-z0-9,~=_*-]+)?$", re.I)
    dns_rules = [r for r in merged if dns_ok.match(r)]

    domains = {d for r in merged if (d := domain_of(r))}

    header = ""  # no comments by request
    out_main = OUT / "adguard-hagezi-merged.txt"
    out_main.write_text(header + "\n".join(merged) + "\n", encoding="utf-8", newline="\n")

    out_dns = OUT / "adguard-hagezi-merged-dns.txt"
    out_dns.write_text(header + "\n".join(dns_rules) + "\n", encoding="utf-8", newline="\n")

    # pairwise overlap of the rule sets
    keys = [k for k, _, _ in SOURCES]
    sets = {k: set() for k in keys}
    for low, srcs in origin.items():
        for s in srcs:
            sets[s].add(low)
    overlap = {}
    for i, a in enumerate(keys):
        for b in keys[i + 1:]:
            overlap[f"{a} & {b}"] = len(sets[a] & sets[b])

    exclusive = Counter()
    for low, srcs in origin.items():
        if len(srcs) == 1:
            exclusive[srcs[0]] += 1

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": per_source,
        "totals": {
            "source_files": len(SOURCES),
            "raw_bytes": sum(v["bytes"] for v in per_source.values()),
            "raw_lines": total_lines,
            "rules_read": sum(v["rules"] for v in per_source.values()),
            "unique_rules": len(merged),
            "duplicates_removed": sum(v["rules"] for v in per_source.values()) - len(merged),
            "unique_domains": len(domains),
            "output_bytes": out_main.stat().st_size,
            "output_sha256": hashlib.sha256(out_main.read_bytes()).hexdigest(),
            "dns_variant_rules": len(dns_rules),
            "dns_variant_sha256": hashlib.sha256(out_dns.read_bytes()).hexdigest(),
        },
        "syntax_breakdown": dict(sorted(syntax.items())),
        "overlap": overlap,
        "rules_per_source": {k: len(sets[k]) for k in keys},
        "exclusive_rules": {k: exclusive.get(k, 0) for k in keys},
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    for key, _, _ in SOURCES:
        s = per_source[key]
        print(f"{key:22} {s['rules']:>9,} rules  {s['unique_rules']:>9,} uniq  "
              f"{s['internal_duplicates']:>6,} internal dupes  {s['comments_removed']:>4} comments")

    print()
    print(f"raw lines           : {total_lines:,}")
    print(f"unique rules        : {len(merged):,}")
    print(f"duplicates removed  : {sum(v['rules'] for v in per_source.values()) - len(merged):,}")
    print(f"unique domains      : {len(domains):,}")
    print(f"output              : {out_main.name}  {out_main.stat().st_size:,} bytes")
    print(f"dns-only variant    : {out_dns.name}  {len(dns_rules):,} rules")
    print("syntax              :", dict(sorted(syntax.items())))

    print("\npairwise overlap:")
    for k, v in overlap.items():
        print(f"  {k:45} {v:,}")

    print("\nrules found only in this source:")
    for k in keys:
        print(f"  {k:22} {exclusive.get(k, 0):>9,}")


if __name__ == "__main__":
    main()
