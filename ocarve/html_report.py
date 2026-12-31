from __future__ import annotations

import json
from typing import Any, Dict, List

from .app import VERSION, human_size
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles

# ═══════════════════════════════════════════════════════════════
# HTML REPORT
# ═══════════════════════════════════════════════════════════════

_TONE = {"complete": "ok", "COMPLETE": "ok", "cut or damaged": "high", "FRAGMENT": "high", "end not known": "medium"}


def _name(key: str) -> str:
    return key.replace("_", " ").capitalize()


def report_page(data: Dict[str, Any]) -> str:
    """Self-contained page for any result of the menu; names and text from the image are escaped."""
    files = data.get("files") or data.get("carved") or []
    files = files if isinstance(files, list) else []
    body = ""
    if files or "output_dir" in data:
        states: Dict[str, int] = {}
        for f in files:
            state = f.get("state") or f.get("status")
            states[state] = states.get(state, 0) + 1
        body += html_tiles([("Files", len(files), human_size(sum(f["size"] for f in files)))]
                           + [(str(k).lower().capitalize(), n, "files") for k, n in states.items()])
        kinds: Dict[str, int] = {}
        for f in files:
            kinds[f["type"]] = kinds.get(f["type"], 0) + 1
        if len(kinds) > 1:
            body += html_bars("Files by type", sorted(kinds.items(), key=lambda x: -x[1])[:15])
        rows: List[List[Any]] = []
        for f in files:
            state = f.get("state") or f.get("status")
            rows.append([f["type"], (f["offset"], "n"), (f"{f['size']:,}", "n"), (html_chip(str(state).lower(), _TONE.get(state, "info")), "n"),
                         f["file"].rsplit("/", 1)[-1], (f"{f['entropy']}", "n"), f["sha256"],
                         ", ".join(f"{k}: {v}" for k, v in f.get("metadata", {}).items())])
        body += "<h2>Carved files</h2>" + html_search("Filter by type, name, hash…") + html_table(
            ["Type", "Offset", "Bytes", "State", "File", "Entropy", "SHA-256", "Metadata"], rows, find=True)
    facts: List[List[Any]] = []
    for key, value in data.items():
        if key in ("source", "files", "carved") and (key == "source" or isinstance(value, list)):
            continue
        if isinstance(value, dict) and value and all(isinstance(v, (int, str, float)) for v in value.values()):
            body += f"<h2>{_name(key)}</h2>" + html_table(["Name", "Value"], [[k, v] for k, v in value.items()])
        elif isinstance(value, dict):
            for name, items in value.items():
                body += _listing(name, items)
        elif isinstance(value, list):
            body += _listing(key, value)
        else:
            facts.append([_name(key), value])
    return html_page("OCarve", VERSION, "khaled.s.haddad · owlsec.org", "file carving report",
                     [("Source", str(data.get("source", "")))], html_table(["Name", "Value"], facts) + body)


def _listing(name: str, items: Any) -> str:
    if not isinstance(items, list) or not items:
        return ""
    head = f"<h2>{html_escape_text(_name(str(name)))} ({len(items)})</h2>"
    if all(isinstance(i, dict) for i in items):
        keys = list(dict.fromkeys(k for i in items for k in i))
        return head + html_table([_name(k) for k in keys], [[_cell(i.get(k, "")) for k in keys] for i in items[:3000]])
    return head + html_table(["Value"], [[_cell(i)] for i in items[:3000]])


def html_escape_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _cell(value: Any) -> str:
    return json.dumps(value, default=str) if isinstance(value, (dict, list)) else str(value)
