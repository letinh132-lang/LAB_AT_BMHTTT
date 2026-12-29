"""Record which supplied DT032 documents and datasets are actually present."""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
OUTPUT = ROOT / "results" / "webpki_reproduction" / "research_source_inventory.csv"
SOURCES = [
    ("user_supplied_prompt", Path(r"C:\Users\Admin\Dropbox\PC\Downloads\Prompt_DT032.txt"), "User-authorized implementation requirements; recorded as provenance"),
    ("paper_pdf", ROOT / "01_Tai_lieu_nghien_cuu" / "Paper_DT032.pdf", "Paper supplied inside project"),
    ("student_report_docx", WORKSPACE / "11CNPM2_LETHANHTINH_1150080160.docx", "Prior report; inspected as existing evidence"),
    ("presentation_pptx", WORKSPACE / "baocaodt032.pptx", "Prior slides; inspected as existing evidence"),
    ("article_supplement_zip", WORKSPACE / "tyaf018_supplemental_files.zip", "Contains .tex and .cls only; no raw data"),
    ("historical_tso_repo", ROOT / "paper_reproduction" / "trust_stores_2023", "Full git worktree pinned to 2023-07-30 commit"),
    ("current_tso_repo", ROOT / "paper_reproduction" / "trust_stores_observatory", "Full git checkout pinned to local default-branch HEAD"),
    ("historical_tso_license", ROOT / "paper_reproduction" / "trust_stores_2023" / "LICENSE", "MIT License; retain attribution and notice when redistributing covered code/data"),
    ("current_tso_license", ROOT / "paper_reproduction" / "trust_stores_observatory" / "LICENSE", "MIT License; retain attribution and notice when redistributing covered code/data"),
    ("supplemental_root_pem_tar", WORKSPACE / "trust_stores_as_pem.tar.gz", "Supplied latest PEM archive; not substituted for historical data"),
    ("tso_head_zip", WORKSPACE / "trust_stores_observatory-HEAD.zip", "Supplied archive; recorded separately from commit-addressed data"),
    ("excel_160_de_tai", WORKSPACE / "160_DE_TAI.xlsx", "Requested Excel workbook/sheet not found; no values inferred"),
]

def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for key, path, note in SOURCES:
        present = path.exists()
        file = path.is_file() if present else False
        rows.append({
            "source_key": key,
            "workspace_relative_path": str(path.relative_to(WORKSPACE)) if path.is_relative_to(WORKSPACE) else str(path),
            "availability": "PRESENT" if present else "MISSING",
            "sha256": digest(path) if file else "",
            "size_bytes": path.stat().st_size if file else "",
            "note": note,
        })
    with OUTPUT.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {OUTPUT}")

if __name__ == "__main__":
    main()
