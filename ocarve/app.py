from __future__ import annotations

import collections
import hashlib
import math
import os
import time
from datetime import datetime
from typing import Dict

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    PURPLE  = "\033[38;5;141m"
    TEAL    = "\033[38;5;80m"
    PINK    = "\033[38;5;219m"


def color(text, clr): return f"{clr}{text}{C.RESET}"


VERSION  = "2.0"


NO_COLOR = bool(os.environ.get("NO_COLOR"))


def c(text, clr): return text if NO_COLOR else color(text, clr)


BANNER = r"""
   ██████╗  ██████╗ █████╗ ██████╗ ██╗   ██╗███████╗
  ██╔═══██╗██╔════╝██╔══██╗██╔══██╗██║   ██║██╔════╝
  ██║   ██║██║     ███████║██████╔╝██║   ██║█████╗
  ██║   ██║██║     ██╔══██║██╔══██╗╚██╗ ██╔╝██╔══╝
  ╚██████╔╝╚██████╗██║  ██║██║  ██║ ╚████╔╝ ███████╗
   ╚═════╝  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝"""


def banner():
    print(c(BANNER, C.CYAN))
    print(c(f"           File Carving Suite  v{VERSION}", C.MAGENTA))
    print(c("   JPEG|PNG|PDF|ZIP|EXE|ELF|Office|Video|Audio|Crypto", C.WHITE))
    print()
    print(c("  Author  : ", C.DIM+C.WHITE) + c("khaled.s.haddad", C.CYAN) +
          c("   |   Website : ", C.DIM+C.WHITE) + c("owlsec.org", C.CYAN))
    print(c("─" * 62, C.CYAN))
    print()


def show_help():
    print()
    print(c("╔" + "═"*60 + "╗", C.CYAN))
    print(c("║", C.CYAN) + c(f"           OCarve v{VERSION}  — Help & Usage" + " "*20, C.BOLD+C.WHITE) + c("║", C.CYAN))
    print(c("╠" + "═"*60 + "╣", C.CYAN))
    sections = [
        ("DESCRIPTION", [
            "OCarve recovers hidden or deleted files from raw binary",
            "data: disk images, memory dumps, network captures,",
            "forensic evidence files, or any binary stream.",
            "Uses signature-based (header/footer) carving with",
            "validation, deduplication, and metadata extraction.",
        ]),
        ("MENU OPTIONS", [
            "[1]  Auto Carve        — Carve all known file types",
            "[2]  Selective Carve   — Choose specific file types",
            "[3]  Deep Scan         — Scan with all signatures",
            "[4]  Disk Image        — MBR/GPT/FAT/NTFS/EXT analysis",
            "[5]  String Harvest    — Extract strings + IOC patterns",
            "[6]  Entropy Map       — Visualize file structure",
            "[7]  Signature Scanner — Detect embedded signatures",
            "[8]  Fragment Recovery — Recover partial files",
            "[9]  Metadata Extract  — EXIF/ELF/PE/PDF metadata",
            "[C]  Custom Rules      — Load YARA-style JSON rules",
            "[O]  Output Dir        — Set base dir for carves/reports",
            "[V]/[D] Toggles        — Verbose output / SHA-256 dedup",
            "[H]  Help              — This help page",
            "[0]  Exit              — Quit OCarve",
        ]),
        ("SUPPORTED FILE TYPES", [
            "Images  : JPEG, PNG, GIF, BMP, TIFF, WebP, ICO, PSD",
            "Docs    : PDF, DOCX, XLSX, PPTX, ODT, RTF, CHM",
            "Archives: ZIP, RAR, 7z, GZIP, BZIP2, XZ, TAR, CAB",
            "Exec    : EXE/DLL (PE), ELF, Mach-O, Java CLASS",
            "Media   : MP3, MP4, AVI, MKV, FLAC, WAV, OGG, MOV",
            "Data    : SQLite, LevelDB, PCAP, EVT, REG hive",
            "Crypto  : PEM/DER certs, SSH keys, LUKS, BitLocker",
            "Scripts : Python, Bash, PHP, PS1, Perl, Ruby",
        ]),
        ("NEW IN V2.0", [
            "Streaming mmap carve — handles images larger than RAM",
            "Custom JSON rules — import your own signatures",
            "Deduplication — skip files with identical SHA-256",
            "GPT & EXT2/3/4 filesystem parsing",
            "LUKS / BitLocker + VeraCrypt entropy heuristic",
            "Deep PE/ELF validation with headers & metadata",
            "EXIF extractor for JPEG, PNG chunk reader",
            "HTML interactive report export",
            "IPv6, MAC, CVE, BTC address IOC extraction",
            "ETA & speed display on all long operations",
            "Exact sizing: RIFF/BMP/DER/GZIP/ZIP-EOCD lengths",
            "SHA256SUMS manifest written in every carve folder",
            "CLI: -o DIR  --no-dedup  --quiet  --no-color",
        ]),
        ("FORENSICS NOTES", [
            "Disk images: dd if=/dev/sda of=image.dd bs=4M",
            "Memory: use volatility/avml to capture, then OCarve",
            "Carved files may be fragmented — verify after carving",
            "SHA-256 hashes logged for evidence chain of custody",
        ]),
        ("DISCLAIMER", [
            "Use OCarve only on evidence you own or are authorized",
            "to analyze. Respect privacy and local laws.",
        ]),
    ]
    for title, lines in sections:
        hdr = f"  ┌─ {title}"
        print(c("║", C.CYAN) + c(hdr, C.YELLOW) + " " * max(60-len(hdr), 0) + c("║", C.CYAN))
        for line in lines:
            row = f"  │  {line}"
            print(c("║", C.CYAN) + c(row, C.WHITE) + " " * max(60-len(row), 0) + c("║", C.CYAN))
        print(c("║", C.CYAN) + " "*60 + c("║", C.CYAN))
    print(c("╚" + "═"*60 + "╝", C.CYAN))
    print()


def clr_screen(): os.system('cls' if os.name == 'nt' else 'clear')


def pause():
    try:
        input(c("\n[↩] Press Enter to return to main menu...", C.YELLOW))
    except EOFError:
        raise SystemExit(0)


def print_header(title):
    print(); print(c("─"*62, C.CYAN))
    print(c(f"  {title}", C.BOLD+C.CYAN)); print(c("─"*62, C.CYAN))


def section(title):
    print(); print(c(f"  ┌─ {title}", C.YELLOW+C.BOLD))


def get_stamp(): return datetime.now().strftime("%Y%m%d_%H%M%S")


MMAP_THRESHOLD = 256 * 1024 * 1024   # files above this are mmap'd, not read


MAX_PER_SIG    = 100                 # carve cap per signature per run


SCAN_HIT_CAP   = 10_000              # scanner hit cap per signature


DEEP_HIT_CAP   = 5_000               # deep-scan hit cap per signature


EXPORT_BASE    = ["."]               # where reports go (set via -o / menu [O])


def clean_path(p: str) -> str:
    """Normalise a typed / drag-and-dropped path (quotes, ~, $VARS)."""
    p = (p or "").strip()
    if len(p) >= 2 and p[0] == p[-1] and p[0] in "'\"":
        p = p[1:-1]
    return os.path.abspath(os.path.expandvars(os.path.expanduser(p))) if p else ""


def find_all(data, needle: bytes, limit: int):
    """Yield offsets of needle in data (bytes or mmap), at most `limit`."""
    pos, n = 0, 0
    if not needle: return
    while n < limit:
        idx = data.find(needle, pos)
        if idx == -1: return
        yield idx
        n += 1; pos = idx + 1


def contains(data, needle: bytes) -> bool:
    return bool(needle) and data.find(needle) != -1


def human_size(n):
    if n < 1024:         return f"{n} B"
    if n < 1_048_576:    return f"{n/1024:.1f} KB"
    if n < 1_073_741_824:return f"{n/1_048_576:.1f} MB"
    return f"{n/1_073_741_824:.2f} GB"


def hash_bytes(data: bytes) -> Dict[str,str]:
    return {
        "md5":    hashlib.md5(data).hexdigest(),
        "sha1":   hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def compute_entropy(data: bytes) -> float:
    if not data: return 0.0
    counts = collections.Counter(data)
    total  = len(data)
    return -sum((c_/total)*math.log2(c_/total) for c_ in counts.values() if c_ > 0)


class ProgressBar:
    def __init__(self, total: int, prefix: str = "  Progress", width: int = 36,
                 unit: str = "sigs"):
        self.total   = max(total, 1)
        self.unit    = unit
        self.prefix  = prefix
        self.width   = width
        self.current = 0
        self._start  = time.monotonic()

    def update(self, current: int):
        self.current = current
        pct     = min(current / self.total, 1.0)
        filled  = int(pct * self.width)
        bar     = c("█"*filled, C.CYAN) + c("░"*(self.width-filled), C.DIM)
        elapsed = time.monotonic() - self._start
        speed   = current / elapsed if elapsed > 0 else 0
        eta_str = ""
        if speed > 0 and current < self.total:
            eta = (self.total - current) / speed
            eta_str = f"  ETA {int(eta)}s"
        print(f"\r{self.prefix}: [{bar}] "
              f"{c(f'{pct*100:.1f}%', C.WHITE)} "
              f"{c(self._fmt(current)+'/'+self._fmt(self.total), C.DIM)}"
              f"{c(eta_str, C.DIM)}",
              end="", flush=True)

    def _fmt(self, n):
        return human_size(n) if self.unit == "bytes" else f"{n} {self.unit}"

    def done(self): print()


def set_no_color(flag: bool = True) -> None:
    global _NO_COLOR
    _NO_COLOR = flag
