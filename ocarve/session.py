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
from .html_report import report_page
from .validators import NON_CARVABLE, candidates, validate_carved

class CarveSession:
    """Holds state for a single carving run."""

    def __init__(self, custom_rules: Optional[List[Tuple]] = None,
                 verbose: bool = True, dedup: bool = True, out_base: str = "."):
        self.custom_rules  = custom_rules or []
        self.verbose       = verbose
        self.dedup         = dedup
        self.out_base      = out_base
        self._seen_hashes: Set[str] = set()
        self.capped: List[str] = []       # signatures that reached the limit per run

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
        self.capped.clear()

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
        cat, name, header = sig[0], sig[1], sig[2]
        carved = []
        count  = 0
        if name in NON_CARVABLE or not header:
            return carved

        for idx, chunk_size, state in candidates(data, sig):
            if count >= MAX_PER_SIG:
                self.capped.append(name)
                break
            chunk = data[idx: idx + chunk_size]
            if chunk_size < 16 or not validate_carved(chunk, name):
                continue

            # Deduplication
            if self.dedup:
                h256 = hashlib.sha256(chunk).hexdigest()
                if h256 in self._seen_hashes:
                    continue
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
                continue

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
                "state":      state,
                "size":       len(chunk),
                "size_human": human_size(len(chunk)),
                "entropy":    round(ent, 3),
                "md5":        hashes["md5"],
                "sha256":     hashes["sha256"],
                "metadata":   meta,
            }
            carved.append(entry)
            count += 1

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
        with open(fname, "w", encoding="utf-8") as f:
            f.write(report_page(data_dict))
        print(c(f"[✔] HTML report: {fname}", C.GREEN))
