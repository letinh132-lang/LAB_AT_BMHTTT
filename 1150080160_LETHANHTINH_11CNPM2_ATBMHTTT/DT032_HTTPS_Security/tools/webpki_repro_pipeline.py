"""Reproduce WebPKI trust-store comparisons from pinned TSO snapshots.

This script reads repository data only. It never executes code from the
Trust Stores Observatory checkout. CA-brand counts are intentionally left
unevaluated unless a separately verified mapping is supplied.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
import warnings
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding


ROOT = Path(__file__).resolve().parents[1]
REPRO = ROOT / "paper_reproduction"
HISTORICAL = REPRO / "trust_stores_2023"
CURRENT = REPRO / "trust_stores_observatory"
OUT_DEFAULT = ROOT / "results" / "webpki_reproduction"
STORE_FILES = {
    "Apple": "apple.yaml",
    "Google": "google_aosp.yaml",
    "Microsoft": "microsoft_windows.yaml",
    "Mozilla": "mozilla_nss.yaml",
    "OpenJDK": "openjdk.yaml",
    "Oracle": "oracle_java.yaml",
}
VENN_STORES = ("Microsoft", "Apple", "Mozilla")
PUBLISHED_FIGURE11 = {
    "Microsoft_only": 38,
    "Apple_only": 7,
    "Mozilla_only": 2,
    "Microsoft_Apple_only": 9,
    "Microsoft_Mozilla_only": 6,
    "Apple_Mozilla_only": 3,
    "all_three": 52,
}
PUBLISHED_FIGURE5_BRANDS = {
    "Apple": 71,
    "Google": 66,
    "Microsoft": 105,
    "Mozilla": 63,
    "OpenJDK": 35,
    "Oracle": 37,
}


def git(repository: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repository), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    ).stdout.strip()


def repo_info(repository: Path) -> dict[str, str]:
    return {
        "commit": git(repository, "rev-parse", "HEAD"),
        "commit_time_utc": git(repository, "show", "-s", "--format=%cI", "HEAD"),
        "remote": git(repository, "remote", "get-url", "origin"),
        "branch": git(repository, "branch", "--show-current") or "detached",
    }


def read_yaml(path: Path) -> tuple[dict, bytes]:
    raw = path.read_bytes()
    loaded = yaml.safe_load(raw)
    if not isinstance(loaded, dict):
        raise ValueError(f"Expected a YAML object: {path}")
    return loaded, raw


def certificate_metadata(directory: Path, fingerprint: str) -> tuple[dict, str]:
    path = directory / f"{fingerprint}.pem"
    if not path.is_file():
        return {}, "PEM_MISSING"
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            cert = x509.load_pem_x509_certificate(path.read_bytes())
            der = cert.public_bytes(Encoding.DER)
            der_sha256 = hashlib.sha256(der).hexdigest()
            subject = cert.subject.rfc4514_string()
            issuer = cert.issuer.rfc4514_string()
            serial_number = cert.serial_number
    except Exception as exc:  # malformed source object is recorded, not hidden
        return {"pem_error": f"{type(exc).__name__}: {exc}"}, "PEM_INVALID"
    mismatch = der_sha256 != fingerprint.lower()
    extension_error = ""
    with warnings.catch_warnings(record=True) as metadata_warnings:
        warnings.simplefilter("always")
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            server_auth = any(oid == x509.oid.ExtendedKeyUsageOID.SERVER_AUTH for oid in eku)
            eku_text = ";".join(oid.dotted_string for oid in eku)
        except x509.ExtensionNotFound:
            server_auth = None
            eku_text = ""
        except Exception as exc:
            # Some legacy real roots contain extension encodings rejected by
            # the current parser. Preserve the record and report the error.
            server_auth = None
            eku_text = ""
            extension_error = f"{type(exc).__name__}: {exc}"
        serial_hex = format(serial_number, "x")
        not_before = cert.not_valid_before_utc.isoformat()
        not_after = cert.not_valid_after_utc.isoformat()
    parser_warnings = "; ".join(str(w.message) for w in [*caught, *metadata_warnings])
    metadata = {
        "sha256_der": der_sha256,
        "der_hash_matches_source": str(not mismatch).lower(),
        "subject_x509": subject,
        "issuer_x509": issuer,
        "serial_number": serial_hex,
        "serial_number_positive": str(serial_number > 0).lower(),
        "not_before_utc": not_before,
        "not_after_utc": not_after,
        "extended_key_usage_oids": eku_text,
        "tls_server_eku_present": "" if server_auth is None else str(server_auth).lower(),
        "extension_parse_error": extension_error,
        "parser_warnings": parser_warnings,
    }
    return metadata, "DER_HASH_MISMATCH" if mismatch else "OK"


def records_for_snapshot(label: str, folder: Path, info: dict[str, str]):
    root = folder / "trust_stores"
    certificates = folder / "certificates"
    manifest, records = [], []
    for store, filename in STORE_FILES.items():
        path = root / filename
        if not path.is_file():
            manifest.append({"snapshot": label, "store": store, "source_file": str(path), "read_status": "MISSING"})
            continue
        data, raw = read_yaml(path)
        entries = data.get("trusted_certificates")
        if not isinstance(entries, list):
            manifest.append({"snapshot": label, "store": store, "source_file": str(path), "read_status": "NO_TRUSTED_CERTIFICATES"})
            continue
        fingerprints = [
            str(item.get("fingerprint", "")).lower().replace(":", "").strip()
            for item in entries if isinstance(item, dict)
        ]
        fingerprint_counts = Counter(fingerprints)
        status_counts = Counter()
        extension_parse_errors = 0
        parser_warning_count = 0
        missing_subject_count = 0
        invalid_fingerprint_count = 0
        for index, item in enumerate(entries, 1):
            subject = str(item.get("subject_name", "")).strip()
            fingerprint = str(item.get("fingerprint", "")).lower().replace(":", "").strip()
            valid_fingerprint = bool(re.fullmatch(r"[0-9a-f]{64}", fingerprint))
            missing_subject_count += not bool(subject)
            invalid_fingerprint_count += not valid_fingerprint
            metadata, cert_status = certificate_metadata(certificates, fingerprint) if valid_fingerprint else ({}, "INVALID_SOURCE_FINGERPRINT")
            status_counts[cert_status] += 1
            extension_parse_errors += bool(metadata.get("extension_parse_error"))
            parser_warning_count += bool(metadata.get("parser_warnings"))
            records.append({
                "snapshot": label,
                "store": store,
                "entry_number": index,
                "source_subject_name": subject,
                "source_sha256_fingerprint": fingerprint,
                "source_file": str(path.relative_to(ROOT)),
                "source_url": str(data.get("url", "")),
                "source_date_fetched": str(data.get("date_fetched", "")),
                "platform": str(data.get("platform", "")),
                "version": str(data.get("version", "")),
                "trust_purpose": "root-store membership only; TLS server authorization not stated by source",
                "tls_server_usage_claim": "NOT_EVALUATED",
                "pem_status": cert_status,
                "duplicate_within_store": str(fingerprint_counts[fingerprint] > 1).lower(),
                **metadata,
            })
        duplicates = len(fingerprints) - len(set(fingerprints))
        manifest.append({
            "snapshot": label,
            "store": store,
            "platform": str(data.get("platform", "")),
            "version": str(data.get("version", "")),
            "source_url": str(data.get("url", "")),
            "source_date_fetched": str(data.get("date_fetched", "")),
            "repository": info.get("remote", ""),
            "branch_at_checkout": info.get("branch", ""),
            "repository_commit": info.get("commit", ""),
            "repository_commit_time_utc": info.get("commit_time_utc", ""),
            "pinned_repository_url": f"https://github.com/nabla-c0d3/trust_stores_observatory/tree/{info.get('commit', '')}",
            "pinned_dataset_file_url": f"https://github.com/nabla-c0d3/trust_stores_observatory/blob/{info.get('commit', '')}/trust_stores/{filename}",
            "source_file": str(path.relative_to(ROOT)),
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "declared_count": data.get("trusted_certificates_count", ""),
            "listed_count": len(entries),
            "unique_fingerprint_count": len(set(fingerprints)),
            "duplicate_fingerprint_count": duplicates,
            "pem_ok_count": status_counts["OK"],
            "pem_missing_count": status_counts["PEM_MISSING"],
            "pem_invalid_count": status_counts["PEM_INVALID"],
            "der_hash_mismatch_count": status_counts["DER_HASH_MISMATCH"],
            "extension_parse_error_count": extension_parse_errors,
            "parser_warning_record_count": parser_warning_count,
            "missing_subject_count": missing_subject_count,
            "invalid_source_fingerprint_count": invalid_fingerprint_count,
            "read_status": "OK" if str(data.get("trusted_certificates_count")) == str(len(entries)) else "COUNT_MISMATCH",
        })
    return manifest, records


def write_csv(path: Path, rows: list[dict]):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields = list(dict.fromkeys(key for row in rows for key in row.keys()))
    with path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def store_sets(records: list[dict], snapshot: str):
    result = {store: set() for store in STORE_FILES}
    for row in records:
        if row["snapshot"] == snapshot and row["source_sha256_fingerprint"]:
            result[row["store"]].add(row["source_sha256_fingerprint"])
    return result


def jaccard(a: set[str], b: set[str]):
    union = a | b
    return len(a & b) / len(union) if union else None


def time_series(repository: Path, info: dict[str, str]):
    rows = []
    latest_year = int(info["commit_time_utc"][:4])
    for year in range(2014, latest_year + 1):
        cutoff = f"{year + 1}-01-01T00:00:00Z"
        commit = git(repository, "rev-list", "--first-parent", "-1", f"--before={cutoff}", "HEAD")
        if not commit:
            for store in VENN_STORES:
                rows.append({"year": year, "store": store, "root_certificate_count": "NA", "source_commit": "", "commit_time_utc": "", "source_date_fetched": "NA", "status": "NO_COMMIT"})
            continue
        commit_time = git(repository, "show", "-s", "--format=%cI", commit)
        for store in VENN_STORES:
            filename = STORE_FILES[store]
            raw = subprocess.run(["git", "-C", str(repository), "show", f"{commit}:trust_stores/{filename}"], capture_output=True, check=False).stdout
            if not raw:
                rows.append({"year": year, "store": store, "root_certificate_count": "NA", "source_commit": commit, "commit_time_utc": commit_time, "source_date_fetched": "NA", "status": "SOURCE_FILE_ABSENT"})
                continue
            data = yaml.safe_load(raw)
            certs = data.get("trusted_certificates") if isinstance(data, dict) else None
            if not isinstance(certs, list):
                rows.append({"year": year, "store": store, "root_certificate_count": "NA", "source_commit": commit, "commit_time_utc": commit_time, "source_date_fetched": "NA", "status": "SCHEMA_MISSING"})
                continue
            fps = {str(c.get("fingerprint", "")).lower().replace(":", "") for c in certs}
            rows.append({"year": year, "store": store, "root_certificate_count": len(fps), "source_commit": commit, "commit_time_utc": commit_time, "source_date_fetched": str(data.get("date_fetched", "NA")), "status": "OBSERVED"})
    return rows


def run(output: Path = OUT_DEFAULT):
    historical_info = repo_info(HISTORICAL)
    current_info = repo_info(CURRENT)
    manifest_h, records_h = records_for_snapshot("historical_2023_cutoff", HISTORICAL, historical_info)
    manifest_c, records_c = records_for_snapshot("current_repository_head", CURRENT, current_info)
    manifest, records = manifest_h + manifest_c, records_h + records_c
    write_csv(output / "source_manifest.csv", manifest)
    write_csv(output / "roots_standardized.csv", records)

    snapshots = ["historical_2023_cutoff", "current_repository_head"]
    count_rows = []
    all_sets = {}
    for snapshot in snapshots:
        sets = store_sets(records, snapshot)
        all_sets[snapshot] = sets
        manifest_by_store = {r["store"]: r for r in manifest if r["snapshot"] == snapshot}
        for store, fps in sets.items():
            src = manifest_by_store.get(store, {})
            count_rows.append({"snapshot": snapshot, "store": store, "unique_certificate_fingerprints": len(fps), "source_listed_count": src.get("listed_count", "NA"), "source_date_fetched": src.get("source_date_fetched", "NA"), "sha256_yaml": src.get("source_sha256", "NA"), "ca_brand_count": "NA - verified author mapping unavailable"})
    write_csv(output / "root_counts.csv", count_rows)

    jaccard_rows = []
    for snapshot, sets in all_sets.items():
        for i, a in enumerate(STORE_FILES):
            for b in list(STORE_FILES)[i + 1:]:
                common, union = sets[a] & sets[b], sets[a] | sets[b]
                jaccard_rows.append({"snapshot": snapshot, "store_a": a, "store_b": b, "intersection_sha256_count": len(common), "union_sha256_count": len(union), "jaccard_sha256": f"{jaccard(sets[a], sets[b]):.12f}" if union else "NA", "ca_brand_jaccard": "NA - mapping not verified"})
    write_csv(output / "jaccard_fingerprint.csv", jaccard_rows)

    venn_rows = []
    hset = all_sets["historical_2023_cutoff"]
    categories = {
        "Microsoft_only": hset["Microsoft"] - hset["Apple"] - hset["Mozilla"],
        "Apple_only": hset["Apple"] - hset["Microsoft"] - hset["Mozilla"],
        "Mozilla_only": hset["Mozilla"] - hset["Microsoft"] - hset["Apple"],
        "Microsoft_Apple_only": (hset["Microsoft"] & hset["Apple"]) - hset["Mozilla"],
        "Microsoft_Mozilla_only": (hset["Microsoft"] & hset["Mozilla"]) - hset["Apple"],
        "Apple_Mozilla_only": (hset["Apple"] & hset["Mozilla"]) - hset["Microsoft"],
        "all_three": hset["Microsoft"] & hset["Apple"] & hset["Mozilla"],
    }
    for category, values in categories.items():
        venn_rows.append({"category": category, "paper_figure11_published_brand_count": PUBLISHED_FIGURE11[category], "reproduced_2023_sha256_certificate_count": len(values), "difference": "NOT_COMPARABLE: paper counts brands; reproduction counts certificate DER fingerprints", "verified_brand_count": "NA", "interpretation": "published aggregate and raw-certificate count use different units"})
    write_csv(output / "figure11_venn.csv", venn_rows)

    # Secondary analysis of the published Venn counts, clearly separated from
    # raw certificate reconstruction.
    total_brands = sum(PUBLISHED_FIGURE11.values())
    brand_sizes = {
        "Microsoft": PUBLISHED_FIGURE11["Microsoft_only"] + PUBLISHED_FIGURE11["Microsoft_Apple_only"] + PUBLISHED_FIGURE11["Microsoft_Mozilla_only"] + PUBLISHED_FIGURE11["all_three"],
        "Apple": PUBLISHED_FIGURE11["Apple_only"] + PUBLISHED_FIGURE11["Microsoft_Apple_only"] + PUBLISHED_FIGURE11["Apple_Mozilla_only"] + PUBLISHED_FIGURE11["all_three"],
        "Mozilla": PUBLISHED_FIGURE11["Mozilla_only"] + PUBLISHED_FIGURE11["Microsoft_Mozilla_only"] + PUBLISHED_FIGURE11["Apple_Mozilla_only"] + PUBLISHED_FIGURE11["all_three"],
    }
    pair_intersections = {
        ("Microsoft", "Apple"): PUBLISHED_FIGURE11["Microsoft_Apple_only"] + PUBLISHED_FIGURE11["all_three"],
        ("Microsoft", "Mozilla"): PUBLISHED_FIGURE11["Microsoft_Mozilla_only"] + PUBLISHED_FIGURE11["all_three"],
        ("Apple", "Mozilla"): PUBLISHED_FIGURE11["Apple_Mozilla_only"] + PUBLISHED_FIGURE11["all_three"],
    }
    agg_rows = []
    for a, b in (("Microsoft", "Apple"), ("Microsoft", "Mozilla"), ("Apple", "Mozilla")):
        intersection = pair_intersections[(a, b)]
        union = brand_sizes[a] + brand_sizes[b] - intersection
        agg_rows.append({"analysis_type": "published_aggregate_secondary_analysis", "store_a": a, "store_b": b, "intersection_published_brand_groups": intersection, "union_published_brand_groups": union, "jaccard_published_aggregate": f"{intersection / union:.12f}", "raw_data_reconstruction": "separate; see jaccard_fingerprint.csv"})
    write_csv(output / "figure11_published_aggregate_jaccard.csv", agg_rows)

    article_agreement = 167 + 7 + 8 + 4
    observed_agreement = (167 + 4) / article_agreement
    expected_agreement = ((167 + 7) * (167 + 8) + (8 + 4) * (7 + 4)) / article_agreement**2
    table2 = [{
        "analysis_type": "published_aggregate_secondary_analysis",
        "source": "paper Table 2, p. 12; counts copied from published table",
        "n_ballots_with_quorum": article_agreement,
        "both_support": 167,
        "browser_support_ca_oppose": 7,
        "browser_oppose_ca_support": 8,
        "both_oppose": 4,
        "raw_agreement": f"{observed_agreement:.12f}",
        "cohen_kappa": f"{(observed_agreement - expected_agreement) / (1 - expected_agreement):.12f}",
        "note": "aggregate re-analysis only; not row-level ballot data",
    }]
    write_csv(output / "table2_published_aggregate_agreement.csv", table2)

    comparison = []
    for store in STORE_FILES:
        old, new = all_sets[snapshots[0]][store], all_sets[snapshots[1]][store]
        for fp in sorted(old | new):
            comparison.append({"store": store, "sha256_der": fp, "change_status": "retained" if fp in old and fp in new else "added_in_latest_repository" if fp in new else "absent_in_latest_repository", "old_snapshot": snapshots[0], "new_snapshot": snapshots[1], "claim_scope": "observed membership difference only; not a revocation conclusion"})
    write_csv(output / "changes_2023_to_latest.csv", comparison)
    change_summary = []
    for store in STORE_FILES:
        old, new = all_sets[snapshots[0]][store], all_sets[snapshots[1]][store]
        change_summary.append({
            "store": store,
            "historical_root_certificates": len(old),
            "latest_root_certificates": len(new),
            "retained": len(old & new),
            "added_in_latest_repository": len(new - old),
            "absent_in_latest_repository": len(old - new),
            "source_dates_historical": next((r["source_date_fetched"] for r in manifest if r["snapshot"] == snapshots[0] and r["store"] == store), "NA"),
            "source_dates_latest": next((r["source_date_fetched"] for r in manifest if r["snapshot"] == snapshots[1] and r["store"] == store), "NA"),
            "interpretation": "observed membership differences only; absence is not proof of revocation",
        })
    write_csv(output / "change_summary.csv", change_summary)

    # Exact source subject strings that occur in both stores with disjoint
    # fingerprints are listed as candidates, never promoted to CA brands.
    subject_rows = []
    for snapshot, sets in all_sets.items():
        per_store = defaultdict(lambda: defaultdict(set))
        for row in records:
            if row["snapshot"] == snapshot and row["store"] in VENN_STORES:
                per_store[row["store"]][row["source_subject_name"]].add(row["source_sha256_fingerprint"])
        for a, b in (("Microsoft", "Apple"), ("Microsoft", "Mozilla"), ("Apple", "Mozilla")):
            common_subjects = set(per_store[a]) & set(per_store[b])
            for subject in sorted(common_subjects):
                left, right = per_store[a][subject], per_store[b][subject]
                if left.isdisjoint(right):
                    subject_rows.append({"snapshot": snapshot, "store_a": a, "store_b": b, "shared_subject_text": subject, "fingerprints_a": ";".join(sorted(left)), "fingerprints_b": ";".join(sorted(right)), "evidence": "certificate DER fingerprints parsed and hash checked; same subject text is not treated as a CA-brand equivalence"})
    write_csv(output / "common_subject_without_shared_fingerprint.csv", subject_rows)

    # Do not infer CA brands from Organization or subject strings. This file is
    # intentionally pending until a primary-source mapping is documented.
    mapping = []
    seen = set()
    for row in records:
        key = (row["snapshot"], row["store"], row["source_sha256_fingerprint"])
        if key in seen:
            continue
        seen.add(key)
        mapping.append({"snapshot": key[0], "store": key[1], "sha256_der": key[2], "original_subject_name": row["source_subject_name"], "normalized_ca_brand": "", "mapping_rule": "none applied; no author crosswalk recovered; do not equate Organization or subject to brand", "evidence_url": "", "mapping_status": "UNVERIFIED", "review_note": "await primary evidence and independent verification"})
    write_csv(output / "brand_mapping.csv", mapping)

    trend = time_series(CURRENT, current_info)
    write_csv(output / "figure12_history.csv", trend)

    integrity = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "article_doi": "10.1093/cybsec/tyaf018",
        "historical_repository": historical_info,
        "latest_repository": current_info,
        "source_retrieval_time": "not recorded; repositories were already present in workspace",
        "historical_cutoff_rule": "first-parent origin/HEAD commit not later than 2023-07-31T00:00:00Z",
        "paper_figure5_reference_date": "2023-07-30, as cited in article text; store-specific date_fetched retained in source_manifest.csv",
        "figure11_12_date": "not stated explicitly in article text; no assumed equality with Figure 5",
        "trust_purpose_limitation": "Trust-store membership is recorded. TLS server authorization is not inferred from root-store presence.",
        "brand_mapping_status": "author-provided mapping was not found in the supplied supplement or repository files; all local mappings remain UNVERIFIED",
        "counts": {
            "historical_records": len(records_h),
            "latest_records": len(records_c),
            "brand_mapping_records": len(mapping),
            "verified_brand_mapping_records": 0,
        },
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "integrity_manifest.json").write_text(json.dumps(integrity, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(integrity["counts"], indent=2))
    print(f"Output: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUT_DEFAULT)
    args = parser.parse_args()
    run(args.output)


if __name__ == "__main__":
    main()
