"""Sanity checks for the merged output."""
import hashlib
import re
from pathlib import Path

OUT = Path(__file__).resolve().parent / "merged"
main = OUT / "adguard-hagezi-merged.txt"
dns = OUT / "adguard-hagezi-merged-dns.txt"

for path in (main, dns):
    data = path.read_bytes()
    text = data.decode("utf-8")
    lines = text.split("\n")
    assert lines[-1] == "", "missing trailing newline"
    lines = lines[:-1]
    problems = []
    if "\r" in text:
        problems.append("CRLF found")
    if any(not s for s in lines):
        problems.append("blank lines found")
    if any(s != s.strip() for s in lines):
        problems.append("surrounding whitespace found")
    if any(s.startswith(("!", "#", "[", ";")) for s in lines):
        problems.append("comment-like lines found")
    low = [s.lower() for s in lines]
    dupes = len(low) - len(set(low))
    if dupes:
        problems.append(f"{dupes} duplicate rules")
    if low != sorted(low.lower() for _ in []) and False:
        pass
    print(f"{path.name}")
    print(f"  bytes        : {len(data):,}")
    print(f"  rules        : {len(lines):,}")
    print(f"  unique (ci)  : {len(set(low)):,}")
    print(f"  sha256       : {hashlib.sha256(data).hexdigest()}")
    print(f"  first        : {lines[0]}")
    print(f"  last         : {lines[-1]}")
    print(f"  sorted?      : {low == sorted(low)}")
    print(f"  problems     : {problems or 'none'}")
    print()

# relationship between the two files
main_rules = set(main.read_text(encoding="utf-8").splitlines())
dns_rules = set(dns.read_text(encoding="utf-8").splitlines())
dropped = sorted(main_rules - dns_rules)
regex_dropped = [r for r in dropped if r.startswith("/") and r.endswith("/")]
print(f"dns variant drops {len(dropped):,} rules from the full list")
print(f"  of those AdGuard regex rules : {len(regex_dropped)}")
print(f"  of those path/other fragments: {len(dropped) - len(regex_dropped)}")
print(f"  dns variant is a subset     : {dns_rules <= main_rules}")
for r in dropped[:8]:
    print("   sample:", r)
