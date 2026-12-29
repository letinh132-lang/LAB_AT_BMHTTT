
from pathlib import Path
import csv
import hashlib
import re
import yaml

BASE = Path(__file__).resolve().parent
SOURCE = BASE / "trust_stores_2023" / "trust_stores"
OUTPUT = BASE.parent / "results" / "paper"
OUTPUT.mkdir(parents=True, exist_ok=True)

FILES = {
    "Apple": "apple.yaml",
    "Google": "google_aosp.yaml",
    "Microsoft": "microsoft_windows.yaml",
    "Mozilla": "mozilla_nss.yaml",
    "OpenJDK": "openjdk.yaml",
    "Oracle": "oracle_java.yaml",
}

records = []
summary = []

for store, filename in FILES.items():
    path = SOURCE / filename
    if not path.exists():
        raise FileNotFoundError(path)

    raw = path.read_bytes()
    data = yaml.safe_load(raw)
    certs = data["trusted_certificates"]

    seen = set()
    unique_count = 0

    for cert in certs:
        subject = cert["subject_name"]
        fp = str(cert["fingerprint"]).lower().replace(":", "")

        if not re.fullmatch(r"[0-9a-f]{64}", fp):
            raise ValueError(f"Invalid SHA-256: {filename}, {fp}")

        duplicate = fp in seen
        if not duplicate:
            unique_count += 1
        seen.add(fp)

        records.append({
            "root_store": store,
            "subject_name": subject,
            "fingerprint": fp,
            "duplicate_within_store": int(duplicate),
            "source_file": filename,
            "date_fetched": data.get("date_fetched", ""),
            "version": data.get("version", ""),
        })

    declared = data.get("trusted_certificates_count")
    summary.append({
        "root_store": store,
        "source_file": filename,
        "date_fetched": data.get("date_fetched", ""),
        "declared_count": declared,
        "extracted_count": len(certs),
        "unique_fingerprints": unique_count,
        "duplicate_count": len(certs) - unique_count,
        "count_matches": str(declared) == str(len(certs)),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
    })

def save_csv(filename, rows):
    with (OUTPUT / filename).open(
        "w", newline="", encoding="utf-8-sig"
    ) as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

save_csv("roots_extracted.csv", records)
save_csv("rootstore_validation.csv", summary)

for item in summary:
    print(
        f"{item['root_store']}: "
        f"{item['unique_fingerprints']} unique fingerprints; "
        f"{item['duplicate_count']} duplicates; "
        f"count_matches={item['count_matches']}"
    )

print("Saved actual extracted data to:", OUTPUT)
