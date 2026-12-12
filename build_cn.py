#!/usr/bin/env python3
"""Build a slim B4V1 blocklist_cn.bin (<= 580 KB) for ESP32-C3 AdBlock dual-slot safe swap.

Keeps 100% of domestic Chinese lists (cn_extra.txt + Anti-AD) first, then fills
remaining budget up to MAX_ENTRIES with Hagezi Light, deduplicates subdomains
covered by parent domains, and runs the 32-bit FNV-1a top-1M collision guard.
"""
from collections import defaultdict
import io
import os
import re
import sys
import urllib.request
import zipfile

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
U64 = (1 << 64) - 1
MASK32 = 0xFFFFFFFF
MAX_ENTRIES = 145000  # 145,000 * 4 + 4 = 580,004 bytes (~566 KB): fits 2x on 1.31 MB LittleFS

ADG = re.compile(r'^(@@)?\|\|([a-z0-9._-]+)\^?(\$.*)?$', re.I)

CN_SOURCES = [
    os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cn_extra.txt'),
    'https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-domains.txt',
]
GLOBAL_SOURCES = [
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt',
]
TOP1M_LOCAL_CANDIDATES = [
    'top1m.txt',
    r'G:\AI\adblock_product\top1m.txt',
]
TOP1M_URL = 'https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip'


def fnv32(domain: str) -> int:
    h = FNV_OFFSET
    for c in domain.encode('utf-8'):
        h = ((h ^ c) * FNV_PRIME) & U64
    return h & MASK32


def norm(d: str) -> str:
    d = d.strip().lower().lstrip('*').lstrip('.').rstrip('.')
    return d[4:] if d.startswith('www.') else d


def read_text(src: str) -> str:
    if os.path.exists(src):
        return open(src, 'r', encoding='utf-8', errors='ignore').read()
    print(f'downloading {src} ...', file=sys.stderr)
    return urllib.request.urlopen(src, timeout=180).read().decode('utf-8', 'ignore')


def parse_sources(sources: list[str]) -> tuple[set[str], set[str]]:
    domains, allow = set(), set()
    for src in sources:
        for line in read_text(src).splitlines():
            line = line.split('#', 1)[0].strip() if not line.lstrip().startswith(('||', '@@')) else line.strip()
            if not line or line[0] in '!/[':
                continue
            m = ADG.match(line)
            if m:
                if m.group(3):
                    continue
                (allow if m.group(1) else domains).add(norm(m.group(2)))
                continue
            if line.startswith(('||', '@@', '|')) or any(c in line for c in '^$*'):
                continue
            parts = line.split()
            entries = parts[1:] if parts[0] in ('0.0.0.0', '127.0.0.1', '::1', '::') else (parts if len(parts) == 1 else [])
            for d in entries:
                d = norm(d)
                if '.' in d and ' ' not in d:
                    domains.add(d)
    return domains, allow


def drop_parent_covered(domains: set[str]) -> set[str]:
    redundant = set()
    for d in domains:
        p = d
        while '.' in p:
            p = p.split('.', 1)[1]
            if p in domains:
                redundant.add(d)
                break
    return domains - redundant


def load_top1m() -> list[str]:
    for path in TOP1M_LOCAL_CANDIDATES:
        if os.path.exists(path):
            print(f'top-1M guard: local {path}', file=sys.stderr)
            return [norm(l) for l in open(path, 'r', encoding='utf-8', errors='ignore') if '.' in l]
    print('downloading Cisco Umbrella top-1M ...', file=sys.stderr)
    raw = urllib.request.urlopen(TOP1M_URL, timeout=180).read()
    top = []
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        name = zf.namelist()[0]
        with zf.open(name) as f:
            for line in io.TextIOWrapper(f, encoding='utf-8', errors='ignore'):
                parts = line.split(',')
                if parts:
                    d = norm(parts[1] if len(parts) > 1 else parts[0])
                    if '.' in d:
                        top.append(d)
    return top


def apply_top_guard(domains: set[str], top_domains: list[str]) -> set[str]:
    top_by_hash: dict[int, list[str]] = defaultdict(list)
    for d in top_domains:
        top_by_hash[fnv32(d)].append(d)
    safe = set()
    dropped = 0
    for d in domains:
        h = fnv32(d)
        if any(t != d for t in top_by_hash.get(h, ())):
            dropped += 1
            continue
        safe.add(d)
    print(f'top-1M guard dropped: {dropped:,} colliding entries', file=sys.stderr)
    return safe


def main() -> None:
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), 'blocklist_cn.bin'
    )
    cn_raw, cn_allow = parse_sources(CN_SOURCES)
    gl_raw, gl_allow = parse_sources(GLOBAL_SOURCES)
    allow = cn_allow | gl_allow

    # Priority 1: keep 100% of domestic domains
    cn_clean = drop_parent_covered(cn_raw - allow)
    gl_clean = drop_parent_covered((cn_raw | gl_raw) - allow) - cn_clean

    top1m = load_top1m()
    cn_safe = apply_top_guard(cn_clean, top1m)
    gl_safe = apply_top_guard(gl_clean, top1m)

    cn_hashes = {fnv32(d) for d in cn_safe}
    budget = max(0, MAX_ENTRIES - len(cn_hashes))
    gl_hashes_pool = sorted({fnv32(d) for d in gl_safe} - cn_hashes)
    kept_gl = gl_hashes_pool[:budget]

    final_hashes = sorted(cn_hashes | set(kept_gl))
    with open(out_path, 'wb') as f:
        f.write(b'B4V1')
        for h in final_hashes:
            f.write(h.to_bytes(4, 'little'))

    sz = os.path.getsize(out_path)
    print(
        f'CN hashes: {len(cn_hashes):,} | Global hashes: {len(kept_gl):,} | '
        f'Total: {len(final_hashes):,} | Size: {sz:,} B ({sz/1024:.1f} KB) -> {out_path}'
    )


if __name__ == '__main__':
    main()
