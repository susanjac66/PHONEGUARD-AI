
import pandas as pd
from pathlib import Path

# --------------------------------------------------
# EXPERIMENT 27
# Feature-Level Investigation of High
# Probability-Change URLs
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

PROBABILITY_FILE = (
    BASE_DIR / "html_decoding_probability_investigation.csv"
)

FEATURE_FILE = (
    BASE_DIR / "html_decoding_feature_details.csv"
)

# Load existing experiment results
probability_df = pd.read_csv(PROBABILITY_FILE)
feature_df = pd.read_csv(FEATURE_FILE)

print("=" * 75)
print("EXPERIMENT 27 - HIGH PROBABILITY-CHANGE FEATURE ANALYSIS")
print("=" * 75)

print("\nINPUT DATA")
print("-" * 75)
print("Experiment 26 records:", len(probability_df))
print("Experiment 24 records:", len(feature_df))

# The 17 original URL features
feature_names = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "question_count",
    "equal_count",
    "ampersand_count",
    "underscore_count",
    "percent_count",
    "digit_count",
    "subdomain_count",
    "https_used",
    "ip_address_used",
    "suspicious_word_count",
]

difference_columns = [
    f"difference_{feature}" for feature in feature_names
]

required_columns = ["raw_url"] + difference_columns

missing_columns = [
    column for column in required_columns
    if column not in feature_df.columns
]

if missing_columns:
    raise ValueError(
        f"Missing feature columns: {missing_columns}"
    )

if "raw_url" not in probability_df.columns:
    raise ValueError("raw_url missing from Experiment 26 file")

if probability_df["raw_url"].duplicated().any():
    raise ValueError(
        "Duplicate raw URLs found in Experiment 26."
    )

if feature_df["raw_url"].duplicated().any():
    raise ValueError(
        "Duplicate raw URLs found in Experiment 24."
    )

# Select the required feature information
selected_features = feature_df[required_columns].copy()

# Match the top 20 URLs with their feature differences
merged_df = probability_df.merge(
    selected_features,
    on="raw_url",
    how="left",
    validate="one_to_one",
    indicator=True,
)

matched_count = (merged_df["_merge"] == "both").sum()

print("\nDATA MATCHING")
print("-" * 75)
print("Successfully matched records:", matched_count)
print("Unmatched records:", len(merged_df) - matched_count)

if matched_count != len(probability_df):
    raise ValueError(
        "Not all Experiment 26 records matched Experiment 24."
    )

merged_df.drop(columns=["_merge"], inplace=True)

# Sort by largest probability difference
merged_df = merged_df.sort_values(
    "absolute_probability_difference",
    ascending=False,
).reset_index(drop=True)

# --------------------------------------------------
# FEATURE-LEVEL SUMMARY
# --------------------------------------------------

summary_rows = []

for feature in feature_names:

    column = f"difference_{feature}"

    differences = pd.to_numeric(
        merged_df[column],
        errors="coerce"
    )

    valid = differences.dropna()

    changed = valid[valid != 0]

    summary_rows.append({
        "feature": feature,
        "records_analysed": len(valid),
        "records_changed": len(changed),
        "change_percentage": (
            len(changed) / len(valid) * 100
            if len(valid) else 0
        ),
        "mean_absolute_difference": (
            valid.abs().mean() if len(valid) else 0
        ),
        "maximum_absolute_difference": (
            valid.abs().max() if len(valid) else 0
        ),
        "positive_changes": int((valid > 0).sum()),
        "negative_changes": int((valid < 0).sum()),
        "unchanged_records": int((valid == 0).sum()),
    })

summary_df = pd.DataFrame(summary_rows)

summary_df = summary_df.sort_values(
    "records_changed",
    ascending=False
).reset_index(drop=True)

# --------------------------------------------------
# DISPLAY RESULTS
# --------------------------------------------------

print("\nFEATURE CHANGE SUMMARY")
print("-" * 75)

print(
    summary_df.to_string(
        index=False,
        float_format=lambda x: f"{x:.4f}"
    )
)

# Count URLs with at least one changed feature
change_matrix = merged_df[difference_columns].apply(
    pd.to_numeric,
    errors="coerce"
)

urls_with_changes = (
    change_matrix.fillna(0).ne(0).any(axis=1).sum()
)

print("\nOVERALL FEATURE ANALYSIS")
print("-" * 75)

print("Top URLs analysed:", len(merged_df))
print("URLs with at least one changed feature:", urls_with_changes)
print(
    "URLs with no changed features:",
    len(merged_df) - urls_with_changes
)

print("\nTOP 20 PROBABILITY-CHANGE RECORDS")
print("-" * 75)

display_columns = [
    "original_phishing_probability",
    "decoded_phishing_probability",
    "probability_difference",
    "absolute_probability_difference",
]

display_columns += difference_columns

print(
    merged_df[display_columns].to_string(
        index=False,
        float_format=lambda x: f"{x:.4f}"
    )
)

# --------------------------------------------------
# SAVE OUTPUT FILES
# --------------------------------------------------

DETAIL_OUTPUT = (
    BASE_DIR / "experiment27_high_probability_feature_details.csv"
)

SUMMARY_OUTPUT = (
    BASE_DIR / "experiment27_feature_change_summary.csv"
)

merged_df.to_csv(DETAIL_OUTPUT, index=False)
summary_df.to_csv(SUMMARY_OUTPUT, index=False)

print("\nOUTPUT FILES")
print("-" * 75)
print("Detailed analysis:", DETAIL_OUTPUT.name)
print("Feature summary:", SUMMARY_OUTPUT.name)

print("\nExperiment 27 analysis completed.")
print("=" * 75)
