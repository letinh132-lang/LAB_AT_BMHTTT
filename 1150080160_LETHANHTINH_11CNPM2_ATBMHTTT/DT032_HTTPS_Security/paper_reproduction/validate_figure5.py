
from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
DIR = ROOT / "results" / "paper"
FIG = ROOT / "results" / "figures"
FIG.mkdir(parents=True, exist_ok=True)

roots = pd.read_csv(DIR / "roots_extracted.csv", dtype=str)
mapping = pd.read_csv(
    DIR / "ca_brand_mapping_review.csv",
    dtype=str
).fillna("")

required = {
    "subject_name", "ca_brand",
    "review_status", "evidence_url"
}

if not required.issubset(mapping.columns):
    raise ValueError("Thiếu cột trong mapping")

if mapping["subject_name"].duplicated().any():
    raise ValueError("Trùng Subject trong mapping")

if roots.duplicated(
    ["root_store", "fingerprint"]
).any():
    raise ValueError("Trùng fingerprint trong root store")

df = roots.merge(
    mapping,
    on="subject_name",
    how="left",
    validate="many_to_one",
    indicator=True
)

invalid = df[
    (df["_merge"] != "both")
    | (df["review_status"] != "VERIFIED")
    | df["ca_brand"].isna()
    | (df["ca_brand"].fillna("").str.strip() == "")
    | (df["evidence_url"].fillna("").str.strip() == "")
]

if not invalid.empty:
    invalid.to_csv(
        DIR / "unverified_mapping.csv",
        index=False
    )
    raise ValueError(
        f"Mapping chưa hoàn chỉnh: {len(invalid)} "
        "bản ghi chứng chỉ chưa được xác minh."
    )

stores = [
    "Apple", "Google", "Microsoft",
    "Mozilla", "OpenJDK", "Oracle"
]

counts = (
    df.groupby("root_store")["ca_brand"]
    .nunique()
    .reindex(stores)
)

paper = pd.Series({
    "Apple": 71,
    "Google": 66,
    "Microsoft": 105,
    "Mozilla": 63,
    "OpenJDK": 35,
    "Oracle": 37
})

comparison = pd.DataFrame({
    "paper": paper,
    "reproduction": counts
})

comparison.index.name = "root_store"
comparison["difference"] = (
    comparison["reproduction"] - comparison["paper"]
)
comparison["absolute_difference"] = (
    comparison["difference"].abs()
)
comparison["relative_difference_percent"] = (
    comparison["absolute_difference"]
    / comparison["paper"] * 100
)

comparison.to_csv(
    DIR / "figure5_comparison.csv",
    encoding="utf-8-sig"
)

ax = comparison[["paper", "reproduction"]].plot.bar(
    figsize=(11, 6), rot=0
)
ax.set_title("Figure 5 - Paper vs Reproduction")
ax.set_ylabel("Number of CA brands")
ax.set_xlabel("Root store")

plt.tight_layout()
plt.savefig(
    FIG / "figure5_comparison.png",
    dpi=200
)

print(comparison.to_string())
print("Validation: PASS")
