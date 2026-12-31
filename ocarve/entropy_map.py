from __future__ import annotations

import math
import os
from pathlib import Path

from .app import C, ProgressBar, c, compute_entropy, human_size, print_header, section
from .session import CarveSession

def module_entropy_map(session: CarveSession):
    print_header("Entropy Map — Visualize File Structure")
    path = input(c("\n[»] Target file path: ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    try:
        block = int(input(c("[»] Block size bytes (default 2048): ", C.YELLOW)).strip() or "2048")
    except ValueError:
        block = 2048
    if not 64 <= block <= 64 * 1024 * 1024:
        print(c("  [!] Block size must be 64 B – 64 MB — using 2048.", C.YELLOW)); block = 2048

    size   = len(data)
    prog   = ProgressBar(size, "  Measuring", unit="bytes")
    blocks = []
    for i in range(0, size, block):
        blocks.append((i, compute_entropy(data[i:i+block])))
        if len(blocks) % 256 == 0: prog.update(i)
    prog.update(size); prog.done()

    section("Entropy Map")
    print(f"  {c('File    :', C.CYAN)} {os.path.basename(fpath)}")
    print(f"  {c('Size    :', C.CYAN)} {human_size(size)}")
    print(f"  {c('Blocks  :', C.CYAN)} {len(blocks)} × {human_size(block)}")
    print()
    print(f"  {c('OFFSET', C.DIM):<14} {c('ENTROPY MAP', C.DIM):<46} {c('VALUE', C.DIM)}")
    print(c("  " + "─"*66, C.DIM))

    # Keep the on-screen map readable: show at most MAP_ROWS rows; each row is
    # the block with the HIGHEST entropy in its group, so hot spots never vanish.
    MAP_ROWS = 256
    group    = max(1, math.ceil(len(blocks) / MAP_ROWS))
    shown    = [max(blocks[j:j+group], key=lambda b: b[1]) for j in range(0, len(blocks), group)]
    if group > 1:
        print(c(f"  (condensed: 1 row = {group} blocks, peak value shown — full data in report)", C.DIM))
    for off, ent in shown:
        bar_w = int(ent / 8.0 * 40)
        if ent < 1.0:   clr = C.DIM
        elif ent < 4.0: clr = C.GREEN
        elif ent < 6.0: clr = C.CYAN
        elif ent < 7.0: clr = C.YELLOW
        elif ent < 7.5: clr = C.ORANGE
        else:           clr = C.RED
        bar  = c("█"*bar_w, clr) + c("░"*(40-bar_w), C.DIM)
        flag = c(" ← ENC/PACKED", C.RED+C.BOLD) if ent >= 7.5 else ""
        print(f"  {c(f'0x{off:08X}', C.DIM):<14} {bar}  {c(f'{ent:.3f}', clr)}{flag}")

    avg_ent  = sum(e for _, e in blocks) / len(blocks) if blocks else 0
    high_ent = [(o, e) for o, e in blocks if e >= 7.5]
    low_ent  = [(o, e) for o, e in blocks if e < 1.0]

    section("Entropy Statistics")
    print(f"    {c('Average Entropy :', C.CYAN)} {avg_ent:.4f}")
    print(f"    {c('High-Entropy Blk:', C.CYAN)} "
          f"{c(str(len(high_ent)), C.RED if high_ent else C.GREEN)} "
          f"{c('(possible encryption/compression)', C.DIM) if high_ent else ''}")
    print(f"    {c('Low-Entropy Blk :', C.CYAN)} {len(low_ent)} "
          f"{c('(sparse/padding)', C.DIM)}")

    if high_ent:
        section("High-Entropy Regions (encrypted/compressed/packed)")
        for off, ent in high_ent[:20]:
            print(f"    {c(f'0x{off:08X}', C.CYAN)} — entropy: {c(f'{ent:.4f}', C.RED+C.BOLD)}")

    CarveSession.export_report({
        "source": fpath, "block_size": block,
        "average_entropy": round(avg_ent, 4),
        "high_entropy_blocks": len(high_ent),
        "low_entropy_blocks": len(low_ent),
        "blocks": [{"offset": f"0x{o:X}", "entropy": round(e,4)} for o, e in blocks],
    }, f"ocarve_entropy_{Path(fpath).stem}")
