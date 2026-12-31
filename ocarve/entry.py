"""Program entry point (from the original __main__ block)."""

from __future__ import annotations

from .interrupt import single_interrupt
import argparse
import os
import sys

from . import app
from .app import C, EXPORT_BASE, VERSION, c, clean_path
from .main_menu import main_menu


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ocarve",
        description=f"OCarve v{VERSION} — File Carving Suite by khaled.s.haddad / owlsec.org",
        add_help=True)
    parser.add_argument("-V", "--version", action="version", version=f"OCarve {VERSION}")
    parser.add_argument("-o", "--output-dir", metavar="DIR", default=".",
                        help="Base directory for carved files and reports (default: cwd)")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("--no-dedup", action="store_true", help="Disable SHA-256 deduplication")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-file verbose output")
    args = parser.parse_args()

    if args.no_color:
        app.NO_COLOR = True
    out = clean_path(args.output_dir)
    try:
        os.makedirs(out, exist_ok=True)
    except OSError as e:
        parser.error(f"cannot create output dir {out}: {e}")
    if not os.access(out, os.W_OK):
        parser.error(f"output dir not writable: {out}")
    EXPORT_BASE[0] = out

    single_interrupt()
    try:
        main_menu(args)
    except (KeyboardInterrupt, EOFError):
        print(c("\n\n[!] Interrupted by user. Exiting...\n", C.YELLOW))
        sys.exit(0)
