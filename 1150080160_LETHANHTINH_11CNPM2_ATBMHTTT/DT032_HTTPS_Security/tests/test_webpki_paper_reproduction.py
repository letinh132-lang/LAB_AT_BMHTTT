
"""DT032: validation of historical WebPKI root-store data.

Source: Trust Stores Observatory, historical July 2023 snapshot.
These are data reproducibility checks, NOT CA brand counts.
"""

import os
import re
from itertools import combinations
from pathlib import Path

import pytest
import yaml


EXPECTED_COUNTS = {
    "apple": 158,
    "google": 129,
    "microsoft": 251,
    "mozilla": 144,
    "openjdk": 89,
    "oracle": 93,
}

STORES = list(EXPECTED_COUNTS)
PAIRS = list(combinations(STORES, 2))

ALIASES = {
    "apple": ("apple",),
    "google": ("google", "android", "aosp"),
    "microsoft": ("microsoft", "windows"),
    "mozilla": ("mozilla", "firefox"),
    "openjdk": ("openjdk",),
    "oracle": ("oracle",),
}


@pytest.fixture(scope="session")
def historical_data():
    folder = os.environ.get("DT032_TRUST_STORE_DIR")

    if not folder:
        pytest.fail(
            "Set DT032_TRUST_STORE_DIR to the directory "
            "containing the six historical YAML files."
        )

    root = Path(folder)
    if not root.is_dir():
        pytest.fail(f"YAML directory not found: {root}")

    result = {}
    sources = {}

    for path in list(root.rglob("*.yaml")) + list(
        root.rglob("*.yml")
    ):
        with path.open("r", encoding="utf-8") as f:
            doc = yaml.safe_load(f)

        if not isinstance(doc, dict):
            continue

        if "trusted_certificates" not in doc:
            continue

        identity = (
            path.stem + " " + str(doc.get("platform", ""))
        ).lower()

        matches = [
            store for store, words in ALIASES.items()
            if any(word in identity for word in words)
        ]

        if len(matches) == 1:
            store = matches[0]

            if store in result:
                pytest.fail(
                    f"Multiple YAMLs matched {store}: "
                    f"{sources[store]}, {path}"
                )

            result[store] = doc
            sources[store] = str(path)

    missing = sorted(set(STORES) - set(result))

    if missing:
        pytest.fail(
            f"Missing root stores: {missing}. "
            f"Found: {sources}"
        )

    return result


def entries(data, store):
    return data[store]["trusted_certificates"]


def fingerprints(data, store):
    return [
        str(c["fingerprint"]).strip().lower()
        for c in entries(data, store)
    ]


# 5 categories * 6 root stores = 30 tests

@pytest.mark.parametrize("store", STORES)
def test_snapshot_has_certificates(historical_data, store):
    certs = entries(historical_data, store)
    assert isinstance(certs, list)
    assert len(certs) > 0


@pytest.mark.parametrize("store", STORES)
def test_snapshot_has_provenance(historical_data, store):
    doc = historical_data[store]

    assert doc.get("platform")
    assert doc.get("date_fetched")
    assert doc.get("url")


@pytest.mark.parametrize("store", STORES)
def test_all_certificates_have_subject_and_hash(
    historical_data, store
):
    for cert in entries(historical_data, store):
        assert isinstance(cert, dict)
        assert str(cert.get("subject_name", "")).strip()

        fingerprint = str(
            cert.get("fingerprint", "")
        ).strip()

        assert re.fullmatch(
            r"[a-fA-F0-9]{64}", fingerprint
        ), f"{store}: invalid fingerprint"


@pytest.mark.parametrize("store", STORES)
def test_no_duplicate_fingerprint_within_store(
    historical_data, store
):
    hashes = fingerprints(historical_data, store)

    assert len(hashes) == len(set(hashes))


@pytest.mark.parametrize("store", STORES)
def test_historical_certificate_count(
    historical_data, store
):
    doc = historical_data[store]
    actual = len(entries(historical_data, store))

    assert actual == EXPECTED_COUNTS[store], (
        f"{store}: expected "
        f"{EXPECTED_COUNTS[store]}, observed {actual}"
    )

    assert int(
        doc["trusted_certificates_count"]
    ) == actual


# 2 categories * 15 root-store pairs = 30 tests

@pytest.mark.parametrize("left,right", PAIRS)
def test_root_store_pair_has_shared_certificates(
    historical_data, left, right
):
    left_hashes = set(
        fingerprints(historical_data, left)
    )
    right_hashes = set(
        fingerprints(historical_data, right)
    )

    common = left_hashes & right_hashes

    assert len(common) > 0, (
        f"No shared root certificates: "
        f"{left} vs {right}"
    )


@pytest.mark.parametrize("left,right", PAIRS)
def test_shared_certificates_have_consistent_subject(
    historical_data, left, right
):
    def index(store):
        return {
            str(c["fingerprint"]).strip().lower():
                str(c["subject_name"]).strip()
            for c in entries(historical_data, store)
        }

    a = index(left)
    b = index(right)

    for fingerprint in a.keys() & b.keys():
        assert a[fingerprint] == b[fingerprint], (
            f"Subject mismatch for {fingerprint}: "
            f"{left}={a[fingerprint]!r}; "
            f"{right}={b[fingerprint]!r}"
        )


# 3 aggregate data-validation tests

def test_total_certificate_occurrences(historical_data):
    actual = sum(
        len(entries(historical_data, store))
        for store in STORES
    )
    assert actual == 864


def test_global_unique_certificates(historical_data):
    unique = set()

    for store in STORES:
        unique.update(fingerprints(historical_data, store))

    assert len(unique) == 316


def test_global_unique_subject_names(historical_data):
    names = set()

    for store in STORES:
        for cert in entries(historical_data, store):
            names.add(
                str(cert["subject_name"]).strip()
            )

    assert len(names) == 304
