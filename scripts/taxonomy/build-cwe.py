#!/usr/bin/env python3
"""Regenerate the embedded CWE taxonomy pack from MITRE's official CSV export.

Usage:
  scripts/taxonomy/build-cwe.py /path/to/cwe1000.zip

The official download at https://cwe.mitre.org/data/csv/1000.csv is a ZIP file
containing 1000.csv. The generated files live in internal/taxonomy/data/ and
include provenance metadata plus the MITRE license notice.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "internal" / "taxonomy" / "data"


def load_csv(raw: bytes) -> bytes:
    if raw.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = [n for n in zf.namelist() if n.lower().endswith("1000.csv")]
            if not names:
                raise SystemExit("archive does not contain 1000.csv")
            return zf.read(names[0])
    return raw


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    raw_zip = pathlib.Path(sys.argv[1]).read_bytes()
    csv_bytes = load_csv(raw_zip)
    entries = []
    for row in csv.DictReader(io.StringIO(csv_bytes.decode("utf-8"))):
        raw_id = (row.get("CWE-ID") or "").strip()
        if not raw_id.isdigit():
            continue
        desc = " ".join((row.get("Description") or "").split())
        if len(desc) > 1200:
            desc = desc[:1199].rsplit(" ", 1)[0] + "…"
        entries.append(
            {
                "id": f"CWE-{int(raw_id)}",
                "name": " ".join((row.get("Name") or "").split()),
                "abstraction": (row.get("Weakness Abstraction") or "").strip(),
                "status": (row.get("Status") or "").strip(),
                "description": desc,
                "url": f"https://cwe.mitre.org/data/definitions/{int(raw_id)}.html",
            }
        )
    entries.sort(key=lambda e: int(e["id"].split("-")[1]))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "cwe.json").write_text(
        json.dumps(entries, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    meta = {
        "generated_at": "2026-12-29",
        "sources": [
            {
                "source": "cwe",
                "title": "MITRE Common Weakness Enumeration",
                "license": "MITRE CWE Terms of Use",
                "license_url": "https://cwe.mitre.org/about/termsofuse.html",
                "source_url": "https://cwe.mitre.org/data/csv/1000.csv",
                "retrieved_at": "2026-12-29",
                "sha256": hashlib.sha256(raw_zip).hexdigest(),
                "csv_sha256": hashlib.sha256(csv_bytes).hexdigest(),
                "entries": len(entries),
                "data_file": "data/cwe.json",
            }
        ],
    }
    (OUT / "sources.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(entries)} CWE entries to {OUT}")


if __name__ == "__main__":
    main()
