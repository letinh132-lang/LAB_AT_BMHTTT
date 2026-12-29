
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

ROOT = Path("results/comparison")
OUT = ROOT / "figures"
OUT.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(ROOT / "summary.csv")

required = {"method", "run_id", "runtime_s"}
if not required.issubset(df.columns):
    raise ValueError("CSV thiếu cột cần thiết")

df["runtime_s"] = pd.to_numeric(
    df["runtime_s"], errors="raise"
)

if df[["method", "run_id", "runtime_s"]].isna().any().any():
    raise ValueError("Dữ liệu chưa đầy đủ")

if df.duplicated(["method", "run_id"]).any():
    raise ValueError("Trùng lượt chạy")

methods = ["baseline", "proposed"]
runs = sorted(df["run_id"].unique())

for method in methods:
    actual = set(df.loc[df.method == method, "run_id"])
    if actual != set(runs) or len(runs) < 3:
        raise ValueError(
            "Hai phương pháp cần cùng ít nhất 3 lần chạy"
        )

colors = {
    "baseline": "#17877E",
    "proposed": "#C37A42"
}
navy = "#172B42"
grey = "#657589"
bg = "#F6F8FB"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 11,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "savefig.dpi": 240
})

stats = df.groupby("method")["runtime_s"].agg(
    ["mean", "std", "min", "max"]
)

fig = plt.figure(figsize=(13.33, 7.5), facecolor=bg)

fig.text(.06, .93, "DT032  /  EXPERIMENT RESULTS",
         fontsize=11, color=grey, weight="bold")
fig.text(.06, .865, "HTTPS Security Testing",
         fontsize=25, color=navy, weight="bold")
fig.text(.06, .816,
         "Baseline vs Proposed  |  Runtime Benchmark",
         fontsize=12, color=grey)

def kpi(x, method, label):
    mean = stats.loc[method, "mean"]

    panel = FancyBboxPatch(
        (x, .61), .42, .155,
        boxstyle="round,pad=0.012,rounding_size=0.018",
        transform=fig.transFigure,
        facecolor="white", edgecolor="#E0E6ED"
    )
    fig.add_artist(panel)

    fig.text(x+.022, .715, label,
             color=grey, fontsize=12)
    fig.text(x+.022, .642, f"{mean:.2f} s",
             fontsize=30, weight="bold",
             color=colors[method])

kpi(.06, "baseline", "BASELINE")
kpi(.52, "proposed", "PROPOSED")

ratio = (
    stats.loc["proposed", "mean"]
    / stats.loc["baseline", "mean"]
)
fig.text(
    .06, .556,
    f"Proposed runtime: {ratio:.1f}x baseline",
    fontsize=12, color=navy, weight="bold"
)

# Dot plot: keep all three measured observations.
ax = fig.add_axes([.10, .23, .80, .27])
ax.set_facecolor(bg)

for row, method in enumerate(methods):
    values = (
        df[df.method == method]
        .sort_values("run_id")["runtime_s"]
        .to_numpy()
    )
    y = 1-row
    color = colors[method]

    ax.plot(
        [values.min(), values.max()],
        [y, y],
        color=color, linewidth=3,
        alpha=.4, solid_capstyle="round"
    )
    ax.scatter(
        values,
        np.full(len(values), y),
        s=105, color=color,
        edgecolors="white",
        linewidths=1.7, zorder=4
    )

    mean = values.mean()
    ax.scatter(
        [mean], [y],
        marker="D", s=85,
        color=navy, zorder=5
    )

    ax.text(
        mean, y+.19,
        f"Mean {mean:.2f}s",
        ha="center", color=navy,
        fontsize=11, weight="bold"
    )

ax.set_yticks([1, 0], ["Baseline", "Proposed"])
ax.set_xlabel("Elapsed time (seconds)", color=grey)
ax.set_xlim(
    0,
    df["runtime_s"].max() * 1.13
)
ax.set_ylim(-.38, 1.38)
ax.grid(axis="x", alpha=.16)
ax.set_axisbelow(True)
ax.spines["left"].set_visible(False)
ax.spines["bottom"].set_color("#CAD3DD")
ax.tick_params(axis="y", length=0)

fig.text(
    .06, .135,
    "Each circle represents one measured run. "
    "The diamond indicates the mean.",
    fontsize=10, color=grey
)

fig.text(
    .06, .085,
    "Source: results/comparison/summary.csv  "
    "|  Local controlled HTTPS lab",
    fontsize=10, color=grey
)

fig.savefig(
    OUT / "DT032_Runtime_Presentation.png",
    facecolor=fig.get_facecolor(),
    bbox_inches="tight",
    pad_inches=.35
)

plt.close(fig)
print("Saved:", OUT / "DT032_Runtime_Presentation.png")
