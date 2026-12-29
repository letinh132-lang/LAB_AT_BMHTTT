
from pathlib import Path
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

ROOT = Path("results/comparison")
FIG = ROOT / "figures"
FIG.mkdir(parents=True, exist_ok=True)

raw = pd.read_csv(ROOT / "raw_results.csv")
summary = pd.read_csv(ROOT / "summary.csv")

methods = ["baseline", "proposed"]
names = ["Baseline", "Proposed"]

required = {
    "run_id", "method", "mode", "control",
    "ground_truth", "prediction", "runtime_ms", "error"
}
assert required.issubset(raw.columns)

if raw["prediction"].isna().any():
    raise ValueError("Missing predictions: inspect raw_results.csv")

if raw.duplicated(
    ["run_id", "method", "mode", "control"]
).any():
    raise ValueError("Duplicate test case results")

# Ensure every method is evaluated on the same case set.
for run_id, group in raw.groupby("run_id"):
    reference = None
    for method in methods:
        subset = group[group.method == method]
        cases = set(zip(subset["mode"], subset["control"]))
        if reference is None:
            reference = cases
        elif cases != reference:
            raise ValueError("Unmatched evaluation cases")

# Check predictions agree with declared label format.
assert raw["ground_truth"].isin([0, 1]).all()
assert raw["prediction"].isin([0, 1]).all()

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.titleweight": "bold",
    "figure.dpi": 140,
    "savefig.dpi": 220,
})

# Use one run for confusion counts, avoiding tripling
# the same eight cases across repeated measurements.
first_run = sorted(raw.run_id.unique())[0]
sample = raw[raw.run_id == first_run].copy()

rows = []
for method in methods:
    d = sample[sample.method == method]
    y = d.ground_truth.astype(int)
    p = d.prediction.astype(int)

    tp = int(((y == 1) & (p == 1)).sum())
    tn = int(((y == 0) & (p == 0)).sum())
    fp = int(((y == 0) & (p == 1)).sum())
    fn = int(((y == 1) & (p == 0)).sum())

    rows.append({
        "method": method, "TP": tp,
        "TN": tn, "FP": fp, "FN": fn,
        "n": len(d)
    })

counts = pd.DataFrame(rows)
counts.to_csv(FIG / "confusion_counts.csv", index=False)

# FIGURE 1 - Detection outcomes
fig, ax = plt.subplots(figsize=(9, 5.2))
x = np.arange(4)
width = 0.34

for i, method in enumerate(methods):
    vals = counts.loc[
        counts.method == method,
        ["TP", "TN", "FP", "FN"]
    ].iloc[0].values.astype(float)

    bars = ax.bar(
        x + (i - .5) * width,
        vals, width,
        label=names[i],
        alpha=.86
    )
    ax.bar_label(bars, padding=3, fmt="%.0f")

ax.set_xticks(x, ["TP", "TN", "FP", "FN"])
ax.set_ylabel("Number of test cases")
ax.set_title("Detection outcomes | Baseline vs Proposed")
ax.legend(frameon=False)
ax.grid(axis="y", alpha=.15)
ax.set_axisbelow(True)

n = int(counts.iloc[0]["n"])
fig.text(
    .12, .02,
    f"Evaluation: {n} distinct cases, "
    f"run {first_run}. Repeated runs not pooled."
)
fig.tight_layout(rect=[0, .06, 1, 1])
fig.savefig(FIG / "01_detection_outcomes.png")
plt.close(fig)

# FIGURE 2 - Runtime means, std and real observations
fig, ax = plt.subplots(figsize=(9, 5.2))

for i, method in enumerate(methods):
    values = summary.loc[
        summary.method == method, "runtime_s"
    ].astype(float).to_numpy()

    if len(values) < 3:
        raise ValueError("Need at least three runs per method")

    mean = values.mean()
    std = values.std(ddof=1)

    ax.bar(
        i, mean,
        yerr=std, capsize=6,
        width=.48, alpha=.75
    )

    offsets = np.linspace(-.09, .09, len(values))
    ax.scatter(
        i + offsets, values,
        color="black", s=25, zorder=4
    )

    ax.text(
        i, mean + std + max(values) * .035,
        f"{mean:.2f} s",
        ha="center", fontsize=11, weight="bold"
    )

ax.set_xticks(range(2), names)
ax.set_ylabel("Execution time (seconds)")
ax.set_title("Runtime benchmark | Mean, SD and individual runs")
ax.grid(axis="y", alpha=.15)
ax.set_axisbelow(True)
ax.set_ylim(bottom=0)
fig.tight_layout()
fig.savefig(FIG / "02_runtime_benchmark.png")
plt.close(fig)

# FIGURE 3 - Runtime by security control
detail = (
    raw.groupby(["method", "control"])["runtime_ms"]
    .agg(["mean", "std"])
    .reset_index()
)

detail.to_csv(
    FIG / "runtime_by_control.csv", index=False
)

pivot = detail.pivot(
    index="control",
    columns="method",
    values="mean"
)

pivot = pivot.reindex(columns=methods)
pivot = pivot.fillna(0)

ax = (pivot / 1000).plot.bar(
    figsize=(10, 5.5),
    rot=0, width=.7, alpha=.85
)

ax.set_title("Runtime breakdown by security control")
ax.set_ylabel("Mean probe runtime (seconds)")
ax.set_xlabel("")
ax.legend(names, title="", frameon=False)
ax.grid(axis="y", alpha=.15)
ax.set_axisbelow(True)

fig = ax.get_figure()
fig.tight_layout()
fig.savefig(FIG / "03_runtime_breakdown.png")
plt.close(fig)

print("\nDetection outcomes:")
print(counts.to_string(index=False))
print("\nRuntime per control:")
print(detail.to_string(index=False))
print("\nSaved 3 figures to:", FIG)
