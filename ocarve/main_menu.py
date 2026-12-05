from __future__ import annotations

import os
import sys

from .app import C, EXPORT_BASE, banner, c, clean_path, clr_screen, pause, print_header, show_help
from .session import CarveSession
from .auto_carve import module_auto_carve
from .selective_carve import module_selective
from .deep_scan import module_deep_scan
from .disk_image import module_disk_image
from .string_harvest import module_string_harvest
from .entropy_map import module_entropy_map
from .signature_scanner import module_sig_scanner
from .fragment_recovery import module_fragment
from .metadata_extract import module_metadata
from .custom_rules import module_custom_rules

def module_output_dir(session: CarveSession):
    print_header("Output Directory — Carved Files & Reports")
    print(c(f"\n  Current: {os.path.abspath(session.out_base)}", C.CYAN))
    path = clean_path(input(c("[»] New base directory (blank = keep): ", C.YELLOW)))
    if not path: return
    try:
        os.makedirs(path, exist_ok=True)
        if not os.access(path, os.W_OK):
            raise PermissionError("directory is not writable")
        session.out_base = EXPORT_BASE[0] = path
        print(c(f"[✔] Output directory set: {path}", C.GREEN))
    except OSError as e:
        print(c(f"[✘] Cannot use {path}: {e}", C.RED))


def main_menu(args=None):
    session = CarveSession(verbose=not getattr(args, "quiet", False),
                           dedup=not getattr(args, "no_dedup", False),
                           out_base=EXPORT_BASE[0])

    while True:
        clr_screen()
        banner()
        items = [
            ("1", "Auto Carve       ", "Carve all known file types",        C.GREEN),
            ("2", "Selective Carve  ", "Choose specific categories",        C.GREEN),
            ("3", "Deep Scan        ", "Map all signatures + carve",        C.GREEN),
            ("4", "Disk Image       ", "MBR/GPT/FAT/NTFS/EXT analysis",    C.GREEN),
            ("5", "String Harvest   ", "Extract strings & IOC patterns",    C.GREEN),
            ("6", "Entropy Map      ", "Visualize file structure",          C.GREEN),
            ("7", "Signature Scanner", "Detect all embedded signatures",    C.GREEN),
            ("8", "Fragment Recovery", "Recover partial/truncated files",   C.GREEN),
            ("9", "Metadata Extract ", "EXIF/ELF/PE/PDF metadata",          C.TEAL),
            ("C", "Custom Rules     ", f"Load JSON rules ({len(session.custom_rules)} loaded)", C.PURPLE),
            ("O", "Output Dir       ", f"{os.path.abspath(session.out_base)}", C.PURPLE),
        ]
        for num, name, desc, clr in items:
            print(f"  {c(f'[{num}]', clr):<10} {c(name, C.WHITE)} {c('─ '+desc, C.DIM)}")
        print()
        print(c("  [H]", C.YELLOW)  + c("  Help     ", C.WHITE) + c("─ Usage & file type list", C.DIM))
        print(c("  [V]", C.DIM)     + c("  Verbose  ", C.WHITE) +
              c(f"─ {'ON' if session.verbose else 'OFF'} (toggle)", C.DIM))
        print(c("  [D]", C.DIM)     + c("  Dedup    ", C.WHITE) +
              c(f"─ {'ON' if session.dedup else 'OFF'} (toggle SHA-256 dedup)", C.DIM))
        print(c("  [0]", C.RED)     + c("  Exit", C.WHITE))
        print(); print(c("─"*62, C.CYAN))

        try:
            choice = input(c("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); sys.exit(0)

        if   choice == "0": print(c("\n[✔] Goodbye! — owlsec.org\n", C.GREEN)); sys.exit(0)
        elif choice == "H": clr_screen(); banner(); show_help(); pause()
        elif choice == "V": session.verbose = not session.verbose; continue
        elif choice == "D": session.dedup   = not session.dedup;   continue
        elif choice == "1": module_auto_carve(session);    pause()
        elif choice == "2": module_selective(session);     pause()
        elif choice == "3": module_deep_scan(session);     pause()
        elif choice == "4": module_disk_image(session);    pause()
        elif choice == "5": module_string_harvest(session);pause()
        elif choice == "6": module_entropy_map(session);   pause()
        elif choice == "7": module_sig_scanner(session);   pause()
        elif choice == "8": module_fragment(session);      pause()
        elif choice == "9": module_metadata(session);      pause()
        elif choice == "C": module_custom_rules(session);  pause()
        elif choice == "O": module_output_dir(session);    pause()
        else:
            print(c("[✘] Invalid option. Type H for help.", C.RED)); pause()
