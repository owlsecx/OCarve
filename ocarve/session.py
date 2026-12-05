from __future__ import annotations

import hashlib
import json
import mmap
import os
import re
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

from .app import C, EXPORT_BASE, MAX_PER_SIG, MMAP_THRESHOLD, VERSION, c, clean_path, compute_entropy, get_stamp, hash_bytes, human_size
from .signatures import EXT_MAP, FILE_SIGNATURES
from .metadata import extract_metadata
from .validators import NON_CARVABLE, ZIP_NAMES, derive_size, validate_carved, zip_eocd_extra

class CarveSession:
    """Holds state for a single carving run."""

    def __init__(self, custom_rules: Optional[List[Tuple]] = None,
                 verbose: bool = True, dedup: bool = True, out_base: str = "."):
        self.custom_rules  = custom_rules or []
        self.verbose       = verbose
        self.dedup         = dedup
        self.out_base      = out_base
        self._seen_hashes: Set[str] = set()

    def new_out_dir(self, label: str) -> str:
        """Create a fresh, unique output directory under the session base dir."""
        base = os.path.join(self.out_base, f"{label}_{get_stamp()}")
        path, n = base, 1
        while True:
            try:
                os.makedirs(path)
                return path
            except FileExistsError:
                n += 1; path = f"{base}_{n}"

    def reset_dedup(self):
        # Dedup is per run — a second carve of the same image must not be empty.
        self._seen_hashes.clear()

    @staticmethod
    def write_manifest(out_dir: str, files: List[Dict]):
        """sha256sum-compatible manifest for chain-of-custody verification."""
        if not files: return
        try:
            with open(os.path.join(out_dir, "SHA256SUMS"), "w", encoding="utf-8") as f:
                for e in files:
                    f.write(f"{e['sha256']}  {os.path.basename(e['file'])}\n")
            print(c(f"  [✔] Manifest: {os.path.join(out_dir, 'SHA256SUMS')} "
                    f"(verify: sha256sum -c SHA256SUMS)", C.DIM))
        except OSError as e:
            print(c(f"  [✘] Could not write manifest: {e}", C.RED))

    def get_all_sigs(self) -> List[Tuple]:
        return FILE_SIGNATURES + self.custom_rules

    # ── File loader (mmap for large files) ────────────────────────────────────
    @staticmethod
    def read_binary(path: str):
        path = clean_path(path)
        if not path or not os.path.isfile(path):
            print(c(f"[✘] File not found (or not a regular file): {path}", C.RED))
            return None, None
        sz = os.path.getsize(path)
        if sz == 0:
            print(c("[✘] File is empty.", C.RED)); return None, None
        print(c(f"\n  [*] Reading {os.path.basename(path)} ({human_size(sz)})...", C.YELLOW))
        try:
            with open(path, "rb") as f:
                if sz > MMAP_THRESHOLD:
                    # Read-only map: pages are loaded on demand, nothing is
                    # copied into RAM and the evidence can never be modified.
                    data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                    print(c("  [*] Large file — memory-mapped read-only (mmap)", C.DIM))
                else:
                    data = f.read()
            print(c(f"  [✔] Loaded {len(data):,} bytes", C.GREEN))
            return data, path
        except MemoryError:
            print(c("[✘] Not enough memory to load file.", C.RED))
            return None, None
        except (OSError, ValueError) as e:
            print(c(f"[✘] Read error: {e}", C.RED)); return None, None

    # ── Core carver ───────────────────────────────────────────────────────────
    def carve_file(self, data: bytes, sig: Tuple, out_dir: str,
                   file_idx: int) -> List[Dict]:
        cat, name, header, footer, max_size, method = sig
        carved = []
        pos    = 0
        count  = 0
        MAX    = MAX_PER_SIG
        if name in NON_CARVABLE or not header:
            return carved

        while count < MAX:
            idx = data.find(header, pos)
            if idx == -1: break

            exact = derive_size(data, idx, name, max_size)
            if exact is not None:
                chunk_size = exact
            elif method == "hf" and footer:
                end_idx = data.find(footer, idx + len(header), idx + max_size)
                if end_idx != -1:
                    extra      = zip_eocd_extra(data, end_idx) if name in ZIP_NAMES else 0
                    end_idx   += len(footer) + extra
                    chunk_size = min(end_idx - idx, max_size)
                else:
                    chunk_size = min(max_size, len(data) - idx)
            else:
                chunk_size = min(max_size, len(data) - idx)

            if chunk_size < 16:
                pos = idx + 1; continue

            chunk = data[idx: idx + chunk_size]

            if not validate_carved(chunk, cat, name):
                pos = idx + 1; continue

            # Deduplication
            if self.dedup:
                h256 = hashlib.sha256(chunk).hexdigest()
                if h256 in self._seen_hashes:
                    pos = idx + 1; continue
                self._seen_hashes.add(h256)

            safe = re.sub(r'[^\w\-.]', '_', name.lower().split('/')[0])
            ext  = EXT_MAP.get(name, ".bin")
            fname= os.path.join(
                out_dir,
                f"{file_idx + count + 1:04d}_{safe}{ext}")
            try:
                with open(fname, "wb") as f:
                    f.write(chunk)
            except OSError as e:
                print(c(f"\n  [✘] Write failed ({fname}): {e}", C.RED))
                pos = idx + 1; continue

            hashes  = hash_bytes(chunk)
            ent     = compute_entropy(chunk[:4096])
            meta    = extract_metadata(chunk, name)

            entry = {
                "id":         file_idx + count + 1,
                "file":       fname,
                "category":   cat,
                "type":       name,
                "offset":     f"0x{idx:08X}",
                "offset_dec": idx,
                "size":       len(chunk),
                "size_human": human_size(len(chunk)),
                "entropy":    round(ent, 3),
                "md5":        hashes["md5"],
                "sha256":     hashes["sha256"],
                "metadata":   meta,
            }
            carved.append(entry)
            count += 1
            pos    = idx + 1

        return carved

    # ── Report export ─────────────────────────────────────────────────────────
    @staticmethod
    def export_report(data_dict: Dict, prefix: str = "ocarve"):
        print()
        choice = input(c(
            "[?] Export report? [J]SON / [T]XT / [H]TML / [N]o: ", C.YELLOW
        )).strip().upper()
        stamp = get_stamp()
        prefix = os.path.join(EXPORT_BASE[0], prefix)
        try:
            CarveSession._do_export(choice, data_dict, prefix, stamp)
        except OSError as e:
            print(c(f"[✘] Export failed: {e}", C.RED))

    @staticmethod
    def _do_export(choice: str, data_dict: Dict, prefix: str, stamp: str):
        if choice == "J":
            fname = f"{prefix}_{stamp}.json"
            with open(fname, "w", encoding="utf-8") as f:
                json.dump(data_dict, f, indent=2, ensure_ascii=False, default=str)
            print(c(f"[✔] JSON saved: {fname}", C.GREEN))
        elif choice == "T":
            fname = f"{prefix}_{stamp}.txt"
            with open(fname, "w", encoding="utf-8") as f:
                def wr(d, indent=0):
                    for k, v in d.items():
                        if isinstance(v, dict):
                            f.write("  "*indent + f"[{k}]\n"); wr(v, indent+1)
                        elif isinstance(v, list):
                            f.write("  "*indent + f"{k}:\n")
                            for item in v[:1000]:
                                f.write("  "*(indent+1) + f"- {item}\n")
                        else:
                            f.write("  "*indent + f"{k}: {v}\n")
                wr(data_dict)
            print(c(f"[✔] TXT saved: {fname}", C.GREEN))
        elif choice == "H":
            CarveSession._export_html(data_dict, f"{prefix}_{stamp}.html")
        elif choice not in ("", "N"):
            print(c("[!] Unknown choice — report not exported.", C.YELLOW))

    @staticmethod
    def _export_html(data_dict: Dict, fname: str):
        def esc(s): return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
        files = data_dict.get("files", [])
        rows  = ""
        for f in files:
            meta_str = esc(json.dumps(f.get("metadata",{})))
            rows += (f'<tr>'
                     f'<td>{esc(f.get("id",""))}</td>'
                     f'<td style="color:{esc(f.get("category_color",""))}"><b>{esc(f.get("type",""))}</b></td>'
                     f'<td>{esc(f.get("category",""))}</td>'
                     f'<td>{esc(f.get("offset",""))}</td>'
                     f'<td>{esc(f.get("size_human",""))}</td>'
                     f'<td style="color:#e3b341">{esc(f.get("entropy",""))}</td>'
                     f'<td style="font-size:10px">{esc(f.get("sha256","")[:16])}…</td>'
                     f'<td title="{meta_str}" style="font-size:9px;max-width:180px;overflow:hidden">{meta_str[:60]}</td>'
                     f'</tr>\n')

        summary = {k:v for k,v in data_dict.items() if k not in ("files","hits")}
        summary_rows = "\n".join(
            f'<tr><td style="color:#8b949e">{esc(k)}</td><td>{esc(v)}</td></tr>'
            for k,v in summary.items()
        )

        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>OCarve v{VERSION} Report</title>
<style>
 *{{box-sizing:border-box;margin:0;padding:0}}
 body{{font-family:Consolas,monospace;background:#0d1117;color:#e6edf3;font-size:13px}}
 header{{background:#161b22;padding:24px 32px;border-bottom:2px solid #30363d}}
 h1{{color:#39c5cf;font-size:22px;margin-bottom:6px}}
 .sub{{color:#8b949e;font-size:12px}}
 .badges span{{display:inline-block;padding:3px 12px;border-radius:12px;
               font-size:11px;margin:6px 4px 0}}
 section{{padding:20px 32px}}
 h2{{color:#e3b341;margin-bottom:12px;font-size:15px}}
 table{{width:100%;border-collapse:collapse;font-size:12px}}
 th{{background:#161b22;color:#e3b341;padding:8px 10px;text-align:left;
     border-bottom:2px solid #30363d;position:sticky;top:0;z-index:2}}
 td{{padding:7px 10px;border-bottom:1px solid #21262d;vertical-align:top}}
 tr:hover td{{background:#1c2128}}
 .wrap{{overflow-x:auto}}
 footer{{text-align:center;padding:20px;color:#30363d;font-size:11px;
         border-top:1px solid #21262d}}
</style></head><body>
<header>
 <h1>🦉 OCarve v{VERSION} — File Carving Report</h1>
 <div class="sub">Author: khaled.s.haddad · owlsec.org · {esc(datetime.now().isoformat())}</div>
 <div class="badges">
  <span style="background:#238636">Carved: {len(files)}</span>
  <span style="background:#30363d">Source: {esc(str(data_dict.get('source','—')))}</span>
  <span style="background:#30363d">Size: {esc(str(data_dict.get('size_human',data_dict.get('size','—'))))}</span>
 </div>
</header>
<section>
 <h2>Summary</h2>
 <div class="wrap"><table>
  <tr><th>Key</th><th>Value</th></tr>{summary_rows}
 </table></div>
</section>
<section>
 <h2>Carved Files ({len(files)})</h2>
 <div class="wrap"><table>
  <tr><th>#</th><th>Type</th><th>Category</th><th>Offset</th>
      <th>Size</th><th>Entropy</th><th>SHA-256</th><th>Metadata</th></tr>
{rows if rows else '<tr><td colspan="8" style="color:#8b949e">No files carved.</td></tr>'}
 </table></div>
</section>
<footer>OCarve v{VERSION} · khaled.s.haddad · owlsec.org · Authorised security testing use only</footer>
</body></html>"""

        with open(fname, "w", encoding="utf-8") as f:
            f.write(html)
        print(c(f"[✔] HTML report: {fname}", C.GREEN))
