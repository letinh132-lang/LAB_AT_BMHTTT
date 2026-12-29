
from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

BASE = Path(__file__).resolve().parent.parent
INPUT = BASE / "results" / "paper" / "roots_extracted.csv"
OUT = BASE / "results" / "paper"
FIG = BASE / "results" / "figures"
FIG.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(INPUT, dtype=str)

required = {
    "root_store", "subject_name",
    "fingerprint", "duplicate_within_store"
}
if not required.issubset(df.columns):
    raise ValueError("Missing required CSV columns")

if df[list(required)].isna().any().any():
    raise ValueError("Missing required values")

df["fingerprint"] = df["fingerprint"].str.lower()

if df.duplicated(["root_store", "fingerprint"]).any():
    raise ValueError("Duplicate fingerprint within a store")

stores = [
    "Apple", "Google", "Microsoft",
    "Mozilla", "OpenJDK", "Oracle"
]

if set(df["root_store"]) != set(stores):
    raise ValueError("Unexpected or missing root store")

# 1. Count root certificates
counts = (
    df.groupby("root_store")["fingerprint"]
    .nunique()
    .reindex(stores)
)

counts.rename("root_certificate_count").to_csv(
    OUT / "root_certificate_counts.csv"
)

# 2. Fingerprint sets
sets = {
    s: set(df.loc[
        df["root_store"] == s, "fingerprint"
    ])
    for s in stores
}

overlap = pd.DataFrame(index=stores, columns=stores)
jaccard = pd.DataFrame(index=stores, columns=stores)

for a in stores:
    for b in stores:
        intersection = len(sets[a] & sets[b])
        union = len(sets[a] | sets[b])

        overlap.loc[a, b] = intersection
        jaccard.loc[a, b] = (
            intersection / union if union else 0
        )

overlap = overlap.astype(int)
jaccard = jaccard.astype(float)

overlap.to_csv(OUT / "rootstore_overlap.csv")
jaccard.to_csv(OUT / "rootstore_jaccard.csv")

# 3. Subject names for CA-brand review
subjects = (
    df[["subject_name"]]
    .drop_duplicates()
    .sort_values("subject_name")
)
subjects.to_csv(
    OUT / "ca_subjects_for_review.csv",
    index=False,
    encoding="utf-8-sig"
)

# 4. Certificate count chart
fig, ax = plt.subplots(figsize=(10, 5))
bars = ax.bar(counts.index, counts.values)

ax.bar_label(bars)
ax.set_ylabel("Number of root certificates")
ax.set_title("Trust Stores Observatory - 2023 Snapshot")
fig.tight_layout()
fig.savefig(
    FIG / "root_certificate_counts.png",
    dpi=200
)
plt.close(fig)

# 5. Jaccard heatmap
fig, ax = plt.subplots(figsize=(8, 6))
im = ax.imshow(jaccard.values, vmin=0, vmax=1)

ax.set_xticks(range(len(stores)), stores, rotation=35)
ax.set_yticks(range(len(stores)), stores)

for i in range(len(stores)):
    for j in range(len(stores)):
        ax.text(
            j, i, f"{jaccard.iloc[i, j]:.2f}",
            ha="center", va="center",
            color="white" if jaccard.iloc[i, j] > 0.5 else "black"
        )

fig.colorbar(im, ax=ax, label="Jaccard similarity")
ax.set_title("Root Store Similarity by SHA-256 Fingerprint")
fig.tight_layout()
fig.savefig(
    FIG / "rootstore_similarity.png",
    dpi=200
)
plt.close(fig)

print("Total source records:", len(df))
print("Unique fingerprints across all stores:",
      df["fingerprint"].nunique())
print("Distinct certificate subject names:",
      len(subjects))
print("\nCertificate counts:")
print(counts.to_string())
print("\nOverlap matrix:")
print(overlap.to_string())
print("\nSaved results to:", OUT)
print("Saved figures to:", FIG)
