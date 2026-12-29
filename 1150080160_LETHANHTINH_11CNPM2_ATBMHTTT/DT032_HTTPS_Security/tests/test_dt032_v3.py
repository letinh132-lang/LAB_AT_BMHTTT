
import pytest

from tools.dt032_v3 import (
    CASES, baseline, proposed
)


@pytest.mark.parametrize(
    "case_id,control,expected,data",
    CASES,
    ids=[case[0] for case in CASES]
)
def test_proposed_detection(
    case_id, control, expected, data
):
    actual = proposed(control, data)

    assert actual == expected, (
        f"{case_id}: expected={expected}, "
        f"detected={actual}"
    )


@pytest.mark.parametrize(
    "case_id,control,expected,data",
    CASES,
    ids=[case[0] for case in CASES]
)
def test_detector_output_is_binary(
    case_id, control, expected, data
):
    assert baseline(control, data) in (0, 1)
    assert proposed(control, data) in (0, 1)


def test_all_four_security_controls_exist():
    assert {
        case[1] for case in CASES
    } == {"redirect", "hsts", "mixed", "tls"}


def test_unique_case_ids():
    ids = [case[0] for case in CASES]
    assert len(ids) == len(set(ids))


def test_positive_and_negative_cases_per_control():
    for control in {"redirect", "hsts", "mixed", "tls"}:
        labels = {
            case[2] for case in CASES
            if case[1] == control
        }
        assert labels == {0, 1}
