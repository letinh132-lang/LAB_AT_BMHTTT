"""Create figures only from the checked CSV outputs of webpki_repro_pipeline."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Circle


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "results" / "webpki_reproduction"
FIG = DATA / "figures"
STORES = ["Apple", "Google", "Microsoft", "Mozilla", "OpenJDK", "Oracle"]
VENN = ["Microsoft", "Apple", "Mozilla"]


def read_csv(name):
    with (DATA / name).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def save(fig, name):
    fig.savefig(FIG / name, dpi=180, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def main():
    FIG.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False, "axes.spines.right": False})

    counts = read_csv("root_counts.csv")
    snaps = ["historical_2023_cutoff", "current_repository_head"]
    labels = ["TSO at 2023-07-30 commit", "TSO at 2026-11-22 commit"]
    index = {(r["snapshot"], r["store"]): int(r["unique_certificate_fingerprints"]) for r in counts}
    x = np.arange(len(STORES))
    width = 0.38
    fig, ax = plt.subplots(figsize=(10, 5.5))
    for i, snap in enumerate(snaps):
        vals = [index[(snap, store)] for store in STORES]
        bars = ax.bar(x + (i - .5) * width, vals, width, label=labels[i], color=["#4472A6", "#DB8B37"][i])
        ax.bar_label(bars, padding=2, fontsize=8)
    ax.set_xticks(x, STORES)
    ax.set_ylabel("Root certificate SHA-256 entries")
    ax.set_title("Observed root-store certificate counts")
    ax.legend(frameon=False, loc="upper left")
    ax.text(.01, -.2, "Counts are certificates in TSO YAML, not CA brands; dates_fetched differ by store. Current commit is not a same-day collection.", transform=ax.transAxes, fontsize=8)
    save(fig, "root_certificate_counts.png")

    venn_rows = {r["category"]: int(r["reproduced_2023_sha256_certificate_count"]) for r in read_csv("figure11_venn.csv")}
    fig, ax = plt.subplots(figsize=(8, 6))
    colors = ["#4C78A8", "#F58518", "#54A24B"]
    circles = [Circle((-.7, 0), 1.45, alpha=.32, color=colors[0]), Circle((.7, 0), 1.45, alpha=.32, color=colors[1]), Circle((0, 1.05), 1.45, alpha=.32, color=colors[2])]
    for circle in circles:
        ax.add_patch(circle)
    ax.text(-1.35, -1.2, f"MS only\n{venn_rows['Microsoft_only']}", ha="center", va="center")
    ax.text(1.35, -1.2, f"Apple only\n{venn_rows['Apple_only']}", ha="center", va="center")
    ax.text(0, 2.15, f"Mozilla only\n{venn_rows['Mozilla_only']}", ha="center", va="center")
    ax.text(0, -.75, f"MS + Apple only\n{venn_rows['Microsoft_Apple_only']}", ha="center", va="center", fontsize=9)
    ax.text(-.95, .83, f"MS + Mozilla\n{venn_rows['Microsoft_Mozilla_only']}", ha="center", va="center", fontsize=9)
    ax.text(.95, .83, f"Apple + Mozilla\n{venn_rows['Apple_Mozilla_only']}", ha="center", va="center", fontsize=9)
    ax.text(0, .42, f"All three\n{venn_rows['all_three']}", ha="center", va="center", fontsize=9, fontweight="bold")
    ax.text(-1.45, 1.45, "Microsoft", color=colors[0], fontweight="bold")
    ax.text(1.0, 1.45, "Apple", color=colors[1], fontweight="bold")
    ax.text(-.15, 2.85, "Mozilla", color=colors[2], fontweight="bold")
    ax.text(0, -2.05, "Numbers are certificate fingerprints from the 2023 TSO repository snapshot. The paper's Venn is CA brands; its counts are shown separately in the report.", ha="center", fontsize=8, wrap=True)
    ax.set_xlim(-2.3, 2.3); ax.set_ylim(-2.35, 3.25); ax.set_aspect("equal"); ax.axis("off")
    ax.set_title("Figure 11 reconstruction by certificate fingerprint", pad=8)
    save(fig, "figure11_fingerprint_venn.png")

    jrows = read_csv("jaccard_fingerprint.csv")
    for snap, suffix, title in [(snaps[0], "2023", "2023 cutoff snapshot"), (snaps[1], "latest", "Latest repository snapshot")]:
        matrix = np.eye(len(STORES))
        for row in jrows:
            if row["snapshot"] != snap:
                continue
            i, j = STORES.index(row["store_a"]), STORES.index(row["store_b"])
            matrix[i, j] = matrix[j, i] = float(row["jaccard_sha256"])
        fig, ax = plt.subplots(figsize=(7.5, 6.5))
        im = ax.imshow(matrix, cmap="Blues", vmin=0, vmax=1)
        ax.set_xticks(range(len(STORES)), STORES, rotation=35, ha="right")
        ax.set_yticks(range(len(STORES)), STORES)
        for i in range(len(STORES)):
            for j in range(len(STORES)):
                ax.text(j, i, f"{matrix[i,j]:.2f}", ha="center", va="center", color="white" if matrix[i,j] > .55 else "black", fontsize=8)
        fig.colorbar(im, ax=ax, label="Jaccard on SHA-256 DER fingerprint")
        ax.set_title(f"Trust-store similarity - {title}")
        fig.tight_layout()
        save(fig, f"jaccard_heatmap_{suffix}.png")

    trend = read_csv("figure12_history.csv")
    fig, ax = plt.subplots(figsize=(10, 5.5))
    palette = {"Microsoft": "#4C78A8", "Apple": "#F58518", "Mozilla": "#54A24B"}
    for store in VENN:
        values = [r for r in trend if r["store"] == store and r["root_certificate_count"] != "NA"]
        ax.plot([int(r["year"]) for r in values], [int(r["root_certificate_count"]) for r in values], marker="o", label=store, color=palette[store])
    ax.set_xticks(range(2014, 2027, 2))
    ax.set_ylabel("Distinct root certificates in source YAML")
    ax.set_xlabel("Repository state sampled at calendar year end")
    ax.set_title("Observed history available in Trust Stores Observatory")
    ax.legend(frameon=False)
    ax.grid(axis="y", alpha=.2)
    ax.text(.01, -.21, "NA before the first available Git history is not interpolated. Each point is a pinned repository commit; per-store source_date_fetched is in figure12_history.csv.", transform=ax.transAxes, fontsize=8)
    save(fig, "figure12_history.png")

    changes = read_csv("change_summary.csv")
    x = np.arange(len(changes))
    fig, ax = plt.subplots(figsize=(10, 5.5))
    retained = [int(r["retained"]) for r in changes]
    added = [int(r["added_in_latest_repository"]) for r in changes]
    absent = [int(r["absent_in_latest_repository"]) for r in changes]
    ax.bar(x, retained, label="Retained", color="#59A14F")
    ax.bar(x, added, bottom=retained, label="Added in latest TSO", color="#4C78A8")
    bottoms = np.array(retained) + np.array(added)
    ax.bar(x, absent, bottom=bottoms, label="Absent from latest TSO", color="#E15759")
    ax.set_xticks(x, [r["store"] for r in changes])
    ax.set_ylabel("Distinct fingerprints across both snapshots")
    ax.set_title("Observed membership changes: 2023 cutoff to current repository")
    ax.legend(frameon=False, ncols=3, loc="upper left")
    ax.text(.01, -.2, "Absence from the latest data is not evidence of certificate revocation. Store observation dates differ.", transform=ax.transAxes, fontsize=8)
    save(fig, "membership_changes.png")
    print(f"Created figures in {FIG}")


if __name__ == "__main__":
    main()
