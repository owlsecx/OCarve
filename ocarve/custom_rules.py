from __future__ import annotations

import json
import os
import re

from .app import C, c, clean_path, print_header
from .session import CarveSession
from .signatures import EXT_MAP

def module_custom_rules(session: CarveSession):
    print_header("Custom Rules — Load YARA-Style JSON Signature Rules")
    print(c("""
  JSON rule format:
  [
    {
      "category": "custom",
      "name": "My Rule",
      "header": "48656c6c6f",       (hex string)
      "footer": null,               (hex string or null)
      "max_size": 1000000,
      "method": "hm",               ("hf" or "hm")
      "extension": ".bin"           (optional)
    }
  ]
""", C.DIM))

    path = clean_path(input(c("[»] JSON rules file path: ", C.CYAN)))
    if not os.path.isfile(path):
        print(c("[✘] File not found.", C.RED)); return
    try:
        if os.path.getsize(path) > 5 * 1024 * 1024:
            raise ValueError("rules file larger than 5 MB")
        with open(path, "r", encoding="utf-8") as f:
            rules = json.load(f)
        if isinstance(rules, dict):
            rules = [rules]
        if not isinstance(rules, list) or not rules:
            raise ValueError("expected a non-empty JSON list of rule objects")
        loaded = []
        for n, r in enumerate(rules, 1):
            if not isinstance(r, dict) or "header" not in r:
                raise ValueError(f"rule #{n}: missing 'header'")
            header = bytes.fromhex(str(r["header"]).replace(" ", ""))
            footer = bytes.fromhex(str(r["footer"]).replace(" ", "")) if r.get("footer") else None
            method = str(r.get("method", "hf" if footer else "hm"))
            max_sz = int(r.get("max_size", 1_000_000))
            name   = str(r.get("name", f"Custom {n}"))[:64]
            if len(header) < 2:
                raise ValueError(f"rule #{n}: header must be at least 2 bytes")
            if method not in ("hf", "hm"):
                raise ValueError(f"rule #{n}: method must be 'hf' or 'hm'")
            if method == "hf" and not footer:
                raise ValueError(f"rule #{n}: method 'hf' requires a footer")
            if not 16 <= max_sz <= 2_000_000_000:
                raise ValueError(f"rule #{n}: max_size must be 16 B – 2 GB")
            ext = str(r.get("extension", ".bin"))
            if re.fullmatch(r'\.[A-Za-z0-9]{1,10}', ext):
                EXT_MAP.setdefault(name, ext)
            loaded.append((
                re.sub(r'[^\w\-]', '_', str(r.get("category", "custom")))[:24] or "custom",
                name, header, footer, max_sz, method,
            ))
        session.custom_rules = loaded
        print(c(f"[✔] Loaded {len(loaded)} custom rule(s).", C.GREEN))
        for rule in loaded:
            print(f"  {c('→', C.CYAN)} {rule[1]} "
                  f"[{rule[0]}] header:{rule[2].hex()[:16]}…")
    except Exception as e:
        print(c(f"[✘] Failed to load rules: {e}", C.RED))
