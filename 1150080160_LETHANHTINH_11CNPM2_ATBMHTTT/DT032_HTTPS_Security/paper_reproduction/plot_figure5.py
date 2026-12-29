
from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

source = Path("results/paper/rootstore_counts.csv")
output = Path("results/figures")
output.mkdir(parents=True, exist_ok=True)

if not source.exists():
    raise FileNotFoundError(
        "Chưa có dữ liệu phân tích rootstore_counts.csv"
    )

# Số liệu công bố trong Figure 5 của paper.
paper = {
    "Apple": 71,
    "Google": 66,
    "Microsoft": 105,
    "Mozilla": 63,
    "OpenJDK": 35,
    "Oracle": 37,
}

df = pd.read_csv(source)

required = {"root_store", "ca_brand_count"}
if not required.issubset(df.columns):
    raise ValueError(f"CSV phải có các cột {required}")

if df["root_store"].duplicated().any():
    raise ValueError("Trùng tên root store")

observed = df.set_index("root_store")["ca_brand_count"]

if not set(paper).issubset(observed.index):
    raise ValueError("Chưa đủ 6 root store để so sánh")

result = pd.DataFrame({
    "root_store": list(paper),
    "paper": list(paper.values()),
    "reproduction": [observed[k] for k in paper],
})

result["difference"] = (
    result["reproduction"] - result["paper"]
)

result.to_csv(
    "results/paper/figure5_comparison.csv",
    index=False
)

ax = result.plot(
    x="root_store",
    y=["paper", "reproduction"],
    kind="bar",
    figsize=(11, 6),
    rot=0
)

ax.set_ylabel("Number of accepted CA brands")
ax.set_xlabel("Root store")
ax.set_title("Figure 5: Paper vs Reproduction")
plt.tight_layout()
plt.savefig(output / "figure5_comparison.png", dpi=200)

print(result.to_string(index=False))
