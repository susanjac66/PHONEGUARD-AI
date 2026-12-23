
import pandas as pd
from pathlib import Path

print("=" * 75)
print("EXPERIMENT 32 - ENTITY COUNT AND PHISHING SCORE CHANGE RELATIONSHIP")
print("=" * 75)

base = Path(__file__).parent

input_file = base / "experiment29_comprehensive_entity_details.csv"

required_columns = [
    "raw_url",
    "complete_entity_count",
    "absolute_probability_difference",
    "probability_difference",
    "prediction_changed",
]

df = pd.read_csv(input_file)

missing = [col for col in required_columns if col not in df.columns]

if missing:
    raise ValueError(f"Missing required columns: {missing}")

for col in [
    "complete_entity_count",
    "absolute_probability_difference",
    "probability_difference",
]:
    df[col] = pd.to_numeric(df[col], errors="raise")

df["prediction_changed"] = df["prediction_changed"].astype(bool)

summary = (
    df.groupby("complete_entity_count")
    .agg(
        records=("raw_url", "size"),
        mean_abs_change=("absolute_probability_difference", "mean"),
        median_abs_change=("absolute_probability_difference", "median"),
        max_abs_change=("absolute_probability_difference", "max"),
        mean_signed_change=("probability_difference", "mean"),
        class_changes=("prediction_changed", "sum"),
    )
    .reset_index()
)

pearson = df["complete_entity_count"].corr(
    df["absolute_probability_difference"],
    method="pearson"
)

spearman = df["complete_entity_count"].corr(
    df["absolute_probability_difference"],
    method="spearman"
)

summary["pearson_correlation"] = pearson
summary["spearman_correlation"] = spearman

details_file = base / "experiment32_entity_count_score_details.csv"
summary_file = base / "experiment32_entity_count_score_summary.csv"

df.to_csv(details_file, index=False)
summary.to_csv(summary_file, index=False)

print("\nDATASET INFORMATION")
print("-" * 75)
print("Records analysed:", len(df))
print("Total entity references:", int(df["complete_entity_count"].sum()))

print("\nSCORE CHANGE BY COMPLETE ENTITY COUNT")
print("-" * 75)
print(summary.to_string(index=False))

print("\nCORRELATION ANALYSIS")
print("-" * 75)
print("Pearson correlation:", pearson)
print("Spearman correlation:", spearman)

print("\nCLASSIFICATION ANALYSIS")
print("-" * 75)
print("Total classification changes:", int(df["prediction_changed"].sum()))

print("\nOUTPUT FILES")
print("-" * 75)
print(details_file.name)
print(summary_file.name)

print("\nExperiment 32 completed successfully.")
print("Original dataset and production model were not modified.")
