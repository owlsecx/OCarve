from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from .app import C, c, print_header, section
from .session import CarveSession

def _valid_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s); return True
    except ValueError:
        return False


def module_string_harvest(session: CarveSession):
    print_header("String Harvest — Extract Strings & IOC Patterns")
    path = input(c("\n[»] Target file path: ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    try:
        min_len = int(input(c("[»] Min string length (default 8): ", C.YELLOW)).strip() or "8")
    except ValueError:
        min_len = 8
    if not 3 <= min_len <= 1024:
        print(c("  [!] Min length must be 3-1024 — using 8.", C.YELLOW)); min_len = 8

    print(c(f"\n  [*] Harvesting strings (min {min_len} chars)...\n", C.YELLOW))

    ascii_pat = re.compile(rb'[\x20-\x7e]{' + str(min_len).encode() + rb',}')
    uni_pat   = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_len).encode() + rb',}')

    ascii_str = [m.decode('ascii', errors='replace') for m in ascii_pat.findall(data)]
    uni_str   = []
    for s in uni_pat.findall(data):
        try: uni_str.append(s.decode('utf-16-le'))
        except Exception: pass

    all_str   = ascii_str + uni_str
    full_text = '\n'.join(all_str)

    # IOC Patterns
    patterns = {
        "IPv4":     re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
        "IPv6":     re.compile(r'\b(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}\b'),
        "URL":      re.compile(r'https?://[^\s"\'<>{}\[\]]{5,200}'),
        "Email":    re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}'),
        "WinPath":  re.compile(r'[A-Za-z]:\\[^\x00-\x1f"<>|?*]{3,100}'),
        "UnixPath": re.compile(r'/(?:usr|home|etc|var|bin|tmp|root|opt|proc|sys)/[^\x00-\x1f\s]{3,80}'),
        "Secret":   re.compile(r'(?i)(password|passwd|secret|api.?key|token|auth|bearer)\s*[=:]\s*\S{3,60}'),
        "Hash":     re.compile(r'\b[a-fA-F0-9]{32,64}\b'),
        "RegKey":   re.compile(r'(?i)HKEY_[A-Z_\\]{5,80}'),
        "Base64":   re.compile(r'[A-Za-z0-9+/]{32,}={0,2}'),
        "CVE":      re.compile(r'CVE-\d{4}-\d{4,7}', re.I),
        "MAC":      re.compile(r'\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b'),
        "Bitcoin":  re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'),
        "PGP Key":  re.compile(r'[A-F0-9]{40}'),
        "Domain":   re.compile(r'\b(?:[a-zA-Z0-9\-]+\.){2,}(?:com|net|org|io|gov|edu|co|info)\b'),
    }

    results = {}
    for name, pat in patterns.items():
        matches = list(dict.fromkeys(
            m.group() if hasattr(m,'group') else m
            for m in (pat.finditer(full_text) if name in ("Secret",) else pat.findall(full_text))
        ))
        if name == "IPv4":
            matches = [m for m in matches if _valid_ip(m)]
        results[name] = matches

    section("String Harvest Summary")
    print(f"    {c('Total Strings   :', C.CYAN)} {len(all_str):,}")
    color_map = {"Secret": C.RED+C.BOLD, "CVE": C.RED, "Bitcoin": C.YELLOW,
                 "IPv4": C.GREEN, "IPv6": C.GREEN, "URL": C.BLUE}
    for name, matches in results.items():
        clr = color_map.get(name, C.WHITE)
        print(f"    {c(f'{name:<18}:', C.CYAN)} {c(str(len(matches)), clr)}")

    def show_list(title, items, clr=C.WHITE, limit=20):
        if not items: return
        section(f"{title} ({len(items)})")
        for item in items[:limit]:
            print(f"    {c('→', C.DIM)} {c(str(item)[:120], clr)}")
        if len(items) > limit:
            print(c(f"    … and {len(items)-limit} more", C.DIM))

    show_list("IP Addresses (IPv4)",   results["IPv4"],   C.CYAN)
    show_list("IP Addresses (IPv6)",   results["IPv6"],   C.CYAN)
    show_list("URLs",                  results["URL"],    C.BLUE)
    show_list("Email Addresses",       results["Email"],  C.BLUE)
    show_list("Secrets & Keys",        results["Secret"], C.RED)
    show_list("CVE Identifiers",       results["CVE"],    C.RED+C.BOLD)
    show_list("Bitcoin Addresses",     results["Bitcoin"],C.YELLOW)
    show_list("Domains",               results["Domain"], C.TEAL)
    show_list("Windows Paths",         results["WinPath"],C.YELLOW)
    show_list("Unix Paths",            results["UnixPath"],C.YELLOW)
    show_list("Registry Keys",         results["RegKey"], C.ORANGE)
    show_list("Hashes",                results["Hash"],   C.DIM)
    show_list("MAC Addresses",         results["MAC"],    C.DIM)

    CarveSession.export_report({
        "source": fpath, "total_strings": len(all_str),
        **{k.lower(): v for k, v in results.items()},
        "all_strings": all_str[:3000],
    }, f"ocarve_strings_{Path(fpath).stem}")
