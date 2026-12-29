
from pathlib import Path
from collections import defaultdict, Counter
import xml.etree.ElementTree as ET

import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

# ==================================================
# DT032 - ACADEMIC TEST REPORT CHARTS
# Data source: actual pytest JUnit XML
# ==================================================

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "results/validation/dt032-expanded-final.xml"
OUTPUT = ROOT / "results/figures"
OUTPUT.mkdir(parents=True, exist_ok=True)

if not SOURCE.exists():
    raise FileNotFoundError(
        f"Khong tim thay ket qua pytest: {SOURCE}"
    )

tree = ET.parse(SOURCE)
cases = tree.findall(".//testcase")

if not cases:
    raise ValueError("XML khong chua testcase nao.")

# ----- Extract actual test results -----

records = []

for case in cases:
    name = case.get("name", "")
    classname = case.get("classname", "")

    if case.find("failure") is not None:
        status = "FAIL"
    elif case.find("error") is not None:
        status = "ERROR"
    elif case.find("skipped") is not None:
        status = "SKIP"
    else:
        status = "PASS"

    identity = (classname + " " + name).lower()

    if "test_webpki_paper_reproduction" in identity:
        group = "WebPKI data"
    elif "test_dt032_security_gate" in identity:
        group = "Security Gate"
    else:
        group = "DT032 Core"

    records.append({
        "name": name,
        "group": group,
        "status": status,
    })

total = len(records)
counts = Counter(r["status"] for r in records)
groups = ["DT032 Core", "Security Gate", "WebPKI data"]
statuses = ["PASS", "FAIL", "ERROR", "SKIP"]

group_counts = defaultdict(Counter)
for record in records:
    group_counts[record["group"]][record["status"]] += 1

# ----- Visual style -----

NAVY = "#243B53"
BLUE = "#3E6686"
RED = "#B85C56"
AMBER = "#BF8B4C"
GRAY = "#758393"
LIGHT = "#DCE2E8"
BLACK = "#202B36"

COLORS = {
    "PASS": BLUE,
    "FAIL": RED,
    "ERROR": AMBER,
    "SKIP": GRAY,
}

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 12,
    "axes.titlesize": 17,
    "axes.titleweight": "medium",
    "axes.labelcolor": BLACK,
    "xtick.color": GRAY,
    "ytick.color": BLACK,
    "axes.edgecolor": LIGHT,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "savefig.facecolor": "white",
})


def new_figure(title, subtitle):
    fig, ax = plt.subplots(figsize=(13.33, 7.5))
    fig.subplots_adjust(
        left=0.15, right=0.91,
        top=0.72, bottom=0.20
    )

    fig.text(
        0.075, 0.91, "DT032  /  EXPERIMENTAL RESULTS",
        fontsize=10, color=GRAY
    )
    fig.text(
        0.075, 0.84, title,
        fontsize=22, weight="semibold", color=NAVY
    )
    fig.text(
        0.075, 0.785, subtitle,
        fontsize=11, color=GRAY
    )

    fig.text(
        0.075, 0.075,
        "Source: pytest JUnit XML | DT032 local experiment",
        fontsize=9, color=GRAY
    )

    return fig, ax


def save(fig, filename):
    path = OUTPUT / filename
    fig.savefig(path, dpi=200)
    plt.close(fig)
    print("Exported:", path)


# ==================================================
# FIGURE 01 - Overall test results
# ==================================================

fig, ax = new_figure(
    "01. Overall test results",
    f"Automated test execution | {total} collected test cases"
)

labels = ["PASS", "FAIL", "ERROR"]
values = [counts.get(s, 0) for s in labels]
y = [2, 1, 0]

bars = ax.barh(
    y, values, height=0.45,
    color=[COLORS[s] for s in labels]
)

ax.set_yticks(y, labels)
ax.set_xlim(0, max(values + [1]) * 1.16)
ax.xaxis.set_major_locator(MaxNLocator(integer=True))
ax.set_xlabel("Number of test cases", labelpad=12)

ax.grid(axis="x", color=LIGHT, linewidth=0.7)
ax.set_axisbelow(True)

for bar, value in zip(bars, values):
    ax.text(
        value + max(values + [1]) * 0.015,
        bar.get_y() + bar.get_height() / 2,
        f"{value}",
        va="center", fontsize=14,
        color=BLACK, weight="medium"
    )

ax.text(
    0.0, -0.30,
    f"Pass rate: {counts.get('PASS', 0)/total*100:.2f}%"
    f"    |    Failures: {counts.get('FAIL', 0)}"
    f"    |    Errors: {counts.get('ERROR', 0)}",
    transform=ax.transAxes,
    fontsize=11, color=NAVY
)

save(fig, "01_overall_results.png")


# ==================================================
# FIGURE 02 - Test suite comparison
# ==================================================

fig, ax = new_figure(
    "02. Results by test suite",
    "Core tests, HTTPS Security Gate and WebPKI validation"
)

y = list(range(len(groups)))
left = [0] * len(groups)

for status in statuses:
    values = [
        group_counts[g].get(status, 0)
        for g in groups
    ]

    ax.barh(
        y, values, left=left,
        height=0.45,
        color=COLORS[status], label=status
    )

    left = [
        a + b for a, b in zip(left, values)
    ]

ax.set_yticks(y, groups)
ax.invert_yaxis()
ax.set_xlim(0, max(left) * 1.15)
ax.set_xlabel("Number of test cases", labelpad=12)
ax.xaxis.set_major_locator(MaxNLocator(integer=True))
ax.grid(axis="x", color=LIGHT, linewidth=0.7)
ax.set_axisbelow(True)

for i, amount in enumerate(left):
    ax.text(
        amount + 1.5, i,
        f"n = {amount}",
        va="center", color=BLACK, fontsize=11
    )

ax.legend(
    loc="upper center",
    bbox_to_anchor=(0.5, -0.22),
    ncol=4, frameon=False
)

save(fig, "02_results_by_suite.png")


# ==================================================
# FIGURE 03 - Failure classification
# ==================================================

issues = Counter()

for record in records:
    if record["status"] not in ("FAIL", "ERROR"):
        continue

    name = record["name"].lower()

    if "webwolf" in name:
        issue = "WebWolf connection"
    elif "redirect" in name:
        issue = "HTTP redirect"
    elif "hsts" in name:
        issue = "HSTS policy"
    elif "insecure_script" in name:
        issue = "Mixed content"
    elif "tls13" in name:
        issue = "TLS project policy"
    else:
        issue = "Other"

    issues[(issue, record["status"])] += 1

issue_names = [
    "HTTP redirect",
    "HSTS policy",
    "Mixed content",
    "TLS project policy",
    "WebWolf connection",
    "Other",
]

issue_names = [
    s for s in issue_names
    if any(issues[(s, status)] for status in ("FAIL", "ERROR"))
]

fig, ax = new_figure(
    "03. Failure and error analysis",
    "Classification of non-passing cases from the pytest report"
)

y = list(range(len(issue_names)))
fail_values = [issues[(s, "FAIL")] for s in issue_names]
error_values = [issues[(s, "ERROR")] for s in issue_names]

ax.barh(
    y, fail_values, height=0.45,
    color=RED, label="FAIL"
)

ax.barh(
    y, error_values, left=fail_values,
    height=0.45, color=AMBER, label="ERROR"
)

ax.set_yticks(y, issue_names)
ax.invert_yaxis()
ax.set_xlim(
    0, max(
        [a + b for a, b in zip(fail_values, error_values)]
        + [1]
    ) + 1
)

ax.set_xlabel("Number of non-passing cases", labelpad=12)
ax.xaxis.set_major_locator(MaxNLocator(integer=True))
ax.grid(axis="x", color=LIGHT, linewidth=0.7)
ax.set_axisbelow(True)

for i, (f, e) in enumerate(zip(fail_values, error_values)):
    ax.text(
        f + e + 0.08, i,
        str(f + e), va="center",
        fontsize=12, color=BLACK
    )

ax.legend(
    loc="upper center",
    bbox_to_anchor=(0.5, -0.22),
    ncol=2, frameon=False
)

save(fig, "03_failure_analysis.png")


# ==================================================
# FIGURE 04 - Historical root store data
# These values are independently checked by
# test_webpki_paper_reproduction.py
# ==================================================

stores = [
    "Apple", "Google", "Microsoft",
    "Mozilla", "OpenJDK", "Oracle"
]

cert_counts = [158, 129, 251, 144, 89, 93]

fig, ax = new_figure(
    "04. Historical WebPKI root stores",
    "Trust Stores Observatory | July 2023 snapshot"
)

bars = ax.barh(
    stores, cert_counts,
    height=0.55, color=BLUE
)

ax.invert_yaxis()
ax.set_xlim(0, 290)
ax.set_xlabel("Root certificate occurrences", labelpad=12)
ax.grid(axis="x", color=LIGHT, linewidth=0.7)
ax.set_axisbelow(True)

for bar, value in zip(bars, cert_counts):
    ax.text(
        value + 4,
        bar.get_y() + bar.get_height() / 2,
        str(value), va="center",
        color=BLACK, fontsize=12
    )

fig.text(
    0.075, 0.11,
    "864 occurrences  |  316 unique fingerprints"
    "  |  304 unique subjects",
    fontsize=10, color=NAVY
)

save(fig, "04_historical_root_stores.png")

print()
print("DONE")
print("Total:", total)
print("Pass:", counts.get("PASS", 0))
print("Fail:", counts.get("FAIL", 0))
print("Error:", counts.get("ERROR", 0))
print("Skip:", counts.get("SKIP", 0))
