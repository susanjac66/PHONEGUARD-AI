
import pandas as pd
from pathlib import Path

from ml.phishing_detection.feature_extractor import extract_features


# ============================================================
# EXPERIMENT 24
# FEATURE-LEVEL IMPACT OF HTML ENTITY DECODING
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "html_decoding_model_impact.csv"

DETAIL_OUTPUT = BASE_DIR / "html_decoding_feature_details.csv"
SUMMARY_OUTPUT = BASE_DIR / "html_decoding_feature_summary.csv"


def main():

    print("\n" + "=" * 75)
    print("EXPERIMENT 24 - HTML DECODING FEATURE ANALYSIS")
    print("=" * 75)

    # 1. Verify and load input
    if not INPUT_FILE.exists():
        print("\nERROR: Input file not found:", INPUT_FILE)
        return

    df = pd.read_csv(INPUT_FILE)

    required_columns = {"raw_url", "decoded_url"}

    if not required_columns.issubset(df.columns):
        print("\nERROR: Required columns are missing.")
        print("Available columns:", df.columns.tolist())
        return

    print("\nDATASET INFORMATION")
    print("-" * 75)
    print("Input file:", INPUT_FILE.name)
    print("Total records:", len(df))

    # 2. Extract features using the production feature extractor
    print("\nExtracting features from original URLs...")

    original_features = []
    decoded_features = []
    errors = []

    for index, row in df.iterrows():

        try:
            original = extract_features(row["raw_url"])
            decoded = extract_features(row["decoded_url"])

            original_features.append(original)
            decoded_features.append(decoded)
            errors.append("")

        except Exception as error:

            original_features.append(None)
            decoded_features.append(None)
            errors.append(str(error))

    valid_indices = [
        index
        for index, value in enumerate(original_features)
        if value is not None and decoded_features[index] is not None
    ]

    print("Successful feature pairs:", len(valid_indices))
    print("Feature extraction errors:", len(df) - len(valid_indices))

    if not valid_indices:
        print("\nERROR: No successful feature pairs.")
        return

    # 3. Create feature comparison tables
    original_df = pd.DataFrame(
        [original_features[i] for i in valid_indices]
    ).reset_index(drop=True)

    decoded_df = pd.DataFrame(
        [decoded_features[i] for i in valid_indices]
    ).reset_index(drop=True)

    if original_df.columns.tolist() != decoded_df.columns.tolist():
        print("\nERROR: Feature names or order do not match.")
        return

    feature_names = original_df.columns.tolist()

    # 4. Compare feature values
    differences = decoded_df - original_df

    changed_matrix = differences.ne(0)

    changed_records = changed_matrix.any(axis=1)

    print("\nFEATURE COMPARISON SUMMARY")
    print("-" * 75)
    print("Production features analysed:", len(feature_names))
    print("Records with at least one changed feature:",
          int(changed_records.sum()))
    print("Records with no feature changes:",
          int((~changed_records).sum()))

    # 5. Calculate feature-level statistics
    summary_rows = []

    for feature in feature_names:

        absolute_difference = differences[feature].abs()

        changed_count = int(
            changed_matrix[feature].sum()
        )

        summary_rows.append({
            "feature": feature,
            "changed_records": changed_count,
            "changed_percentage": round(
                changed_count / len(valid_indices) * 100, 2
            ),
            "mean_absolute_difference": round(
                absolute_difference.mean(), 4
            ),
            "maximum_absolute_difference": round(
                absolute_difference.max(), 4
            )
        })

    summary_df = pd.DataFrame(summary_rows)

    summary_df = summary_df.sort_values(
        by=["changed_records", "mean_absolute_difference"],
        ascending=False
    )

    print("\nFEATURES AFFECTED BY HTML DECODING")
    print("-" * 75)
    print(summary_df.to_string(index=False))

    # 6. Create detailed record-level output
    details = df.iloc[valid_indices].reset_index(drop=True).copy()

    details["features_changed"] = changed_matrix.sum(axis=1).values
    details["any_feature_changed"] = changed_records.values

    for feature in feature_names:

        details[f"original_{feature}"] = original_df[feature]
        details[f"decoded_{feature}"] = decoded_df[feature]
        details[f"difference_{feature}"] = differences[feature]

    # 7. Save results separately
    summary_df.to_csv(SUMMARY_OUTPUT, index=False)
    details.to_csv(DETAIL_OUTPUT, index=False)

    print("\nOUTPUT FILES")
    print("-" * 75)
    print("Feature summary:", SUMMARY_OUTPUT)
    print("Detailed comparison:", DETAIL_OUTPUT)

    print("\nIMPORTANT NOTES")
    print("-" * 75)
    print("1. The existing production feature extractor was used.")
    print("2. No model predictions or retraining were performed.")
    print("3. The original dataset was not modified.")
    print("4. The reserved test set was not modified.")
    print("5. URLs were not opened or visited.")
    print("6. Feature differences do not establish malicious behaviour.")

    print("\nEXPERIMENT 24 EXECUTION COMPLETED")
    print("=" * 75)


if __name__ == "__main__":
    main()
