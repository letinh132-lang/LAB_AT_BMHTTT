
from pathlib import Path
from time import perf_counter
import pandas as pd
import matplotlib.pyplot as plt

from tools.dt032_v3 import CASES, baseline, proposed

OUT = Path("results/v3")
OUT.mkdir(parents=True, exist_ok=True)

records = []
methods = {"Baseline": baseline, "Proposed": proposed}

for run in range(1, 4):
    for method, detector in methods.items():
        for case_id, control, truth, signals in CASES:
            start = perf_counter()
            prediction = detector(control, signals)
            elapsed = (perf_counter() - start) * 1000

            records.append({
                "run": run,
                "method": method,
                "case_id": case_id,
                "control": control,
                "ground_truth": truth,
                "prediction": prediction,
                "runtime_ms": elapsed
            })

raw = pd.DataFrame(records)
raw.to_csv(OUT / "raw_predictions.csv", index=False)

# Validate consistency across repeated runs.
if raw.groupby(["method", "case_id"])["prediction"].nunique().max() != 1:
    raise ValueError("Predictions changed between runs")

results = []

for (run, method), group in raw.groupby(["run", "method"]):
    y = group["ground_truth"]
    p = group["prediction"]

    tp = int(((y == 1) & (p == 1)).sum())
    tn = int(((y == 0) & (p == 0)).sum())
    fp = int(((y == 0) & (p == 1)).sum())
    fn = int(((y == 1) & (p == 0)).sum())

    precision = tp / (tp + fp) if tp + fp else float("nan")
    recall = tp / (tp + fn) if tp + fn else float("nan")

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall > 0 else float("nan")
    )

    results.append({
        "run": run,
        "method": method,
        "TP": tp, "TN": tn,
        "FP": fp, "FN": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "cases": len(group)
    })

summary = pd.DataFrame(results)
summary.to_csv(OUT / "metrics.csv", index=False)

# One result per distinct case for the detection chart.
first = raw[raw.run == 1].copy()
first["outcome"] = first.apply(
    lambda r:
    "TP" if r.ground_truth == 1 and r.prediction == 1 else
    "TN" if r.ground_truth == 0 and r.prediction == 0 else
    "FP" if r.ground_truth == 0 else "FN",
    axis=1
)

counts = pd.crosstab(first.method, first.outcome)
counts = counts.reindex(
    index=["Baseline", "Proposed"],
    columns=["TP", "TN", "FP", "FN"],
    fill_value=0
)

counts.to_csv(OUT / "confusion_counts.csv")

# Figure 1: Detection errors (not repeated runs pooled).
ax = counts.plot(
    kind="barh",
    stacked=True,
    figsize=(10, 4.5)
)
ax.set_title("DT032 V3 - Detection outcomes")
ax.set_xlabel("Number of distinct test cases")
ax.set_ylabel("")
ax.legend(title="Outcome", ncol=4)
ax.invert_yaxis()

fig = ax.get_figure()
fig.tight_layout()
fig.savefig(OUT / "01_detection_outcomes.png", dpi=220)
plt.close(fig)

# Figure 2: Quality by method.
metrics = (
    summary.groupby("method")[["precision", "recall", "f1"]]
    .mean()
    .reindex(["Baseline", "Proposed"])
)

ax = metrics.plot(
    kind="bar",
    figsize=(9, 5),
    rot=0
)

ax.set_ylim(0, 1.08)
ax.set_ylabel("Score")
ax.set_title("DT032 V3 - Precision / Recall / F1")
ax.legend(frameon=False)

fig = ax.get_figure()
fig.tight_layout()
fig.savefig(OUT / "02_detection_metrics.png", dpi=220)
plt.close(fig)

# Figure 3: Per-control detected/missed cases.
positive = first[first.ground_truth == 1]
control = (
    positive.groupby(["method", "control"])["prediction"]
    .agg(detected="sum", total="count")
    .reset_index()
)
control["missed"] = control["total"] - control["detected"]
control.to_csv(OUT / "detection_by_control.csv", index=False)

pivot = control.pivot(
    index="control", columns="method", values="detected"
).fillna(0)

ax = pivot.plot(kind="barh", figsize=(9, 5))
ax.set_xlabel("Detected misconfigurations")
ax.set_ylabel("")
ax.set_title("Detection by security control")

fig = ax.get_figure()
fig.tight_layout()
fig.savefig(OUT / "03_detection_by_control.png", dpi=220)
plt.close(fig)

print("\nMETRICS")
print(summary.to_string(index=False))
print("\nDETECTION BY CONTROL")
print(control.to_string(index=False))
print("\nSaved to", OUT)
