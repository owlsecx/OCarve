<h1 align="center">🦉 OCarve</h1>

<p align="center"><b>Signature-Based File Carving Suite</b><br/>
disk images · memory dumps · network captures · raw streams — recover files by signature</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCarve/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Carve only images and media you are authorised to examine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCarve is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCarve recovers files from disk images, memory dumps, network captures and raw
binary streams by scanning for file signatures (JPEG, PNG, PDF, ZIP, EXE, ELF,
Office, video, audio, crypto material and more). It streams through inputs
larger than RAM with mmap, validates carved files, extracts metadata, maps
entropy, supports custom YARA-style rules and deduplicates identical results by
SHA-256.

---

## 💭 Why I built this

File carving tools are either heavyweight forensic suites or one-signature
scripts. On an incident I usually just need to point at an image or a memory
dump and pull out the JPEGs, PDFs and executables — reliably, without loading
the whole thing into RAM, and without carving the same file fifty times because
it appears in overlapping regions. I wanted a focused carver with real
validators (so a "JPEG" is actually a JPEG), entropy mapping to find the
interesting regions, and SHA-256 dedup built in. That is OCarve.

---

## ✨ Features

- **Auto / selective / deep** carving with a large file-signature database
- **Chunked mmap streaming** — carve inputs larger than RAM
- **Validators** so carved files are real (not just a magic-byte match)
- **Disk-image analyzer**, **string harvest**, **entropy map**, **signature scanner**
- **Fragment recovery** and **metadata extraction**
- **Custom YARA-style rules** (JSON importer)
- **SHA-256 deduplication** of identical carved files
- HTML, TXT and JSON reports; interactive menu
- **Exact ends** — the structure of each format (chunks, tables, streams) is followed, so a
  carved file equals the original; every file is marked complete, cut or "end not known"

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCarve` from the
[v2.0.0 release](https://github.com/owlsecx/OCarve/releases/tag/v2.0.0):

```bash
chmod +x OCarve
./OCarve
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCarve.git
cd OCarve
python3 -m ocarve --help
```

---

## 🚀 Usage

```bash
OCarve                      # interactive menu
OCarve -o out/             # set the output base directory
OCarve --no-color --quiet  # pipe-friendly
```

Every carve folder holds a `SHA256SUMS` file; check it with `sha256sum -c SHA256SUMS`.

Run `python3 -m ocarve` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
ocarve/
ocarve/__init__.py
ocarve/__main__.py
ocarve/app.py
ocarve/auto_carve.py
ocarve/custom_rules.py
ocarve/deep_scan.py
ocarve/disk_image.py
ocarve/entropy_map.py
ocarve/entry.py
ocarve/extent.py
ocarve/fragment_recovery.py
ocarve/html_report.py
ocarve/htmlkit.py
ocarve/interrupt.py
ocarve/main_menu.py
ocarve/metadata.py
ocarve/metadata_extract.py
ocarve/selective_carve.py
ocarve/session.py
ocarve/signature_scanner.py
ocarve/signatures.py
ocarve/string_harvest.py
ocarve/validators.py
```

---

## 🔍 Transparency

OCarve is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCarve/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
