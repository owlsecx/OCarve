from __future__ import annotations

from .app import C, ProgressBar, c, contains, print_header
from .session import CarveSession
from .signatures import CAT_COLORS

def module_selective(session: CarveSession):
    print_header("Selective Carve — Choose File Types")
    all_sigs = session.get_all_sigs()
    cats     = sorted(set(s[0] for s in all_sigs))
    print(c("\n  Available categories:\n", C.CYAN))
    for i, cat in enumerate(cats, 1):
        count = sum(1 for s in all_sigs if s[0] == cat)
        clr   = CAT_COLORS.get(cat, C.WHITE)
        print(f"    {c(f'[{i}]', C.GREEN)} {c(cat, clr):<18} ({count} signatures)")

    print()
    sel = input(c("[»] Select (e.g. 1,3,5 or A for all): ", C.YELLOW)).strip().upper()
    if sel == "A":
        selected_cats = cats
    else:
        try:
            indices       = [int(x.strip())-1 for x in sel.split(",") if x.strip()]
            selected_cats = list(dict.fromkeys(cats[i] for i in indices if 0 <= i < len(cats)))
        except (ValueError, IndexError):
            print(c("[✘] Invalid selection.", C.RED)); return

    if not selected_cats:
        print(c("[✘] No categories selected.", C.RED)); return

    selected_sigs = [s for s in all_sigs if s[0] in selected_cats]
    print(c(f"\n  [*] Selected: {', '.join(selected_cats)} ({len(selected_sigs)} signatures)", C.YELLOW))

    path = input(c("\n[»] Target file path: ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    out_dir  = session.new_out_dir("ocarve_selective")
    session.reset_dedup()
    all_carved = []
    file_idx   = 0
    prog       = ProgressBar(len(selected_sigs), "  Carving")

    for i, sig in enumerate(selected_sigs):
        prog.update(i+1)
        if not contains(data, sig[2]): continue
        found = session.carve_file(data, sig, out_dir, file_idx)
        if found:
            file_idx += len(found)
            all_carved.extend(found)
            clr = CAT_COLORS.get(sig[0], C.WHITE)
            if session.verbose:
                for f in found:
                    print(f"\n  {c('[✔]', C.GREEN)} {c(f['type'], clr):<28} "
                          f"{c(f['size_human'], C.WHITE):<10} @ {c(f['offset'], C.DIM)}")
    prog.done()

    CarveSession.write_manifest(out_dir, all_carved)
    print(c(f"\n  [✔] Carved {len(all_carved)} files → {out_dir}/", C.GREEN+C.BOLD))
    CarveSession.export_report({
        "source": fpath, "selected_categories": selected_cats,
        "total_carved": len(all_carved), "output_dir": out_dir,
        "files": all_carved
    }, "ocarve_selective")
