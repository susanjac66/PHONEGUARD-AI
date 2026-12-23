
import re
import html
import pandas as pd
from pathlib import Path

# --------------------------------------------------
# EXPERIMENT 28
# Relationship Between HTML Entity Decoding
# and Phishing Probability Changes
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "html_decoding_model_impact.csv"

DETAIL_OUTPUT = (
    BASE_DIR / "experiment28_html_entity_probability_details.csv"
)

SUMMARY_OUTPUT = (
    BASE_DIR / "experiment28_entity_probability_summary.csv"
)

# Recognise semicolon-terminated HTML entity references
ENTITY_PATTERN = re.compile(
    r"&(?:[A-Za-z][A-Za-z0-9]+|#[0-9]+|#x[0-9A-Fa-f]+);"
)

df = pd.read_csv(INPUT_FILE)

print("=" * 75)
print("EXPERIMENT 28 - HTML ENTITY AND PROBABILITY RELATIONSHIP")
print("=" * 75)

print("\nDATASET INFORMATION")
print("-" * 75)
print("Records loaded:", len(df))

required_columns = [
    "raw_url",
    "decoded_url",
    "probability_difference",
    "absolute_probability_difference",
    "prediction_changed",
]

missing = [
    column for column in required_columns
    if column not in df.columns
]

if missing:
    raise ValueError(f"Missing required columns: {missing}")

if df["raw_url"].isna().any():
    raise ValueError("Missing raw URLs found.")

if df["raw_url"].duplicated().any():
    raise ValueError("Duplicate raw URLs found.")

# --------------------------------------------------
# COUNT RECOGNISED HTML ENTITY REFERENCES
# --------------------------------------------------

def count_html_entities(url):
    matches = ENTITY_PATTERN.findall(str(url))

    return sum(
        1 for entity in matches
        if html.unescape(entity) != entity
    )

df["html_entity_count"] = df["raw_url"].apply(
    count_html_entities
)

df["has_html_entities"] = (
    df["html_entity_count"] > 0
)

# Verify that one-pass HTML decoding matches
# the existing decoded URL field.
df["recreated_decoded_url"] = df["raw_url"].apply(
    lambda url: html.unescape(str(url)).strip()
)

df["decoded_url_matches"] = (
    df["recreated_decoded_url"] == df["decoded_url"]
)

print("\nHTML ENTITY COUNTS")
print("-" * 75)

print(
    "URLs containing HTML entities:",
    int(df["has_html_entities"].sum())
)

print(
    "URLs without HTML entities:",
    int((~df["has_html_entities"]).sum())
)

print(
    "Total recognised entity references:",
    int(df["html_entity_count"].sum())
)

print(
    "URLs matching recreated decoding:",
    int(df["decoded_url_matches"].sum())
)

print(
    "URLs not matching recreated decoding:",
    int((~df["decoded_url_matches"]).sum())
)

# --------------------------------------------------
# GROUP ANALYSIS
# --------------------------------------------------

df["entity_count_group"] = df["html_entity_count"].astype(str)

group_summary = (
    df.groupby("html_entity_count")
    .agg(
        records=("raw_url", "size"),
        mean_absolute_probability_change=(
            "absolute_probability_difference", "mean"
        ),
        median_absolute_probability_change=(
            "absolute_probability_difference", "median"
        ),
        maximum_absolute_probability_change=(
            "absolute_probability_difference", "max"
        ),
        mean_signed_probability_change=(
            "probability_difference", "mean"
        ),
        classification_changes=("prediction_changed", "sum"),
    )
    .reset_index()
    .sort_values("html_entity_count")
)

print("\nPROBABILITY CHANGE BY ENTITY COUNT")
print("-" * 75)

print(
    group_summary.to_string(
        index=False,
        float_format=lambda x: f"{x:.4f}"
    )
)

# --------------------------------------------------
# COMPARE URLS WITH AND WITHOUT ENTITIES
# --------------------------------------------------

comparison = (
    df.groupby("has_html_entities")
    .agg(
        records=("raw_url", "size"),
        mean_entity_count=("html_entity_count", "mean"),
        mean_absolute_probability_change=(
            "absolute_probability_difference", "mean"
        ),
        median_absolute_probability_change=(
            "absolute_probability_difference", "median"
        ),
        maximum_absolute_probability_change=(
            "absolute_probability_difference", "max"
        ),
        classification_changes=("prediction_changed", "sum"),
    )
    .reset_index()
)

print("\nENTITY PRESENT VS ENTITY ABSENT")
print("-" * 75)

print(
    comparison.to_string(
        index=False,
        float_format=lambda x: f"{x:.4f}"
    )
)

# --------------------------------------------------
# CORRELATION ANALYSIS
# --------------------------------------------------

pearson = df[
    ["html_entity_count", "absolute_probability_difference"]
].corr(method="pearson").iloc[0, 1]

spearman = df[
    ["html_entity_count", "absolute_probability_difference"]
].corr(method="spearman").iloc[0, 1]

print("\nCORRELATION ANALYSIS")
print("-" * 75)
print("Pearson correlation:", pearson)
print("Spearman correlation:", spearman)

# --------------------------------------------------
# SAVE RESULTS
# --------------------------------------------------

df.drop(columns=["recreated_decoded_url"]).to_csv(
    DETAIL_OUTPUT,
    index=False
)

group_summary.to_csv(
    SUMMARY_OUTPUT,
    index=False
)

print("\nOUTPUT FILES")
print("-" * 75)
print("Detailed results:", DETAIL_OUTPUT.name)
print("Group summary:", SUMMARY_OUTPUT.name)

print("\nExperiment 28 analysis completed.")
print("=" * 75)
