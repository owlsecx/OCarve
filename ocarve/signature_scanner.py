from __future__ import annotations

import collections
from pathlib import Path

from .app import C, ProgressBar, SCAN_HIT_CAP, c, compute_entropy, find_all, human_size, print_header
from .session import CarveSession
from .signatures import CAT_COLORS

def module_sig_scanner(session: CarveSession):
    print_header("Signature Scanner — Detect All Embedded Signatures")
    path = input(c("\n[»] Target file path: ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    all_sigs = session.get_all_sigs()
    print(c(f"\n  [*] Scanning {human_size(len(data))} for {len(all_sigs)} signatures...\n", C.YELLOW))

    found_map = collections.defaultdict(list)
    prog      = ProgressBar(len(all_sigs), "  Scanning")

    for i, sig in enumerate(all_sigs):
        prog.update(i+1)
        cat, name, header = sig[0], sig[1], sig[2]
        for idx in find_all(data, header, SCAN_HIT_CAP):
            found_map[cat].append({
                "name":        name,
                "offset":      f"0x{idx:08X}",
                "offset_dec":  idx,
                "header_hex":  header.hex()[:16],
                "context_hex": bytes(data[idx:idx+8]).hex(),
                "entropy":     round(compute_entropy(data[idx:idx+256]), 3),
            })
    prog.done()

    total = sum(len(v) for v in found_map.values())
    print(c(f"\n  [✔] {total} signature hits across {len(found_map)} categories\n", C.GREEN+C.BOLD))
    print(c("─"*62, C.CYAN))

    for cat in sorted(found_map.keys()):
        hits = found_map[cat]
        clr  = CAT_COLORS.get(cat, C.WHITE)
        print(f"\n  {c(f'[{cat.upper()}]', clr+C.BOLD)} — {len(hits)} hit(s)")
        for h in hits[:15]:
            print(f"    {c(h['offset'], C.DIM):<14} {c(h['name'], C.WHITE):<32} "
                  f"{c(h['context_hex'], C.DIM):<18} ent:{h['entropy']}")
        if len(hits) > 15:
            print(c(f"    … and {len(hits)-15} more", C.DIM))

    CarveSession.export_report({
        "source": fpath, "total_hits": total,
        "hits_by_category": {
            cat: [{"name":h["name"],"offset":h["offset"],"entropy":h["entropy"]}
                  for h in hits]
            for cat, hits in found_map.items()
        }
    }, f"ocarve_scan_{Path(fpath).stem}")
