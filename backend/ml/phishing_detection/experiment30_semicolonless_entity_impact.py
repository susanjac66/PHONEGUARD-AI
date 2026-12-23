
from pathlib import Path
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent

ENTITY_FILE = BASE_DIR / "experiment29_comprehensive_entity_details.csv"
FEATURE_FILE = BASE_DIR / "html_decoding_feature_details.csv"

DETAILS_OUTPUT = BASE_DIR / "experiment30_semicolonless_entity_details.csv"
SUMMARY_OUTPUT = BASE_DIR / "experiment30_semicolonless_entity_summary.csv"


FEATURES = [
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


def main():
    print("=" * 75)
    print("EXPERIMENT 30 - SEMICOLONLESS HTML ENTITY IMPACT")
    print("=" * 75)

    if not ENTITY_FILE.exists() or not FEATURE_FILE.exists():
        raise FileNotFoundError(
            "Required Experiment 29 input files were not found."
        )

    entity_df = pd.read_csv(ENTITY_FILE)
    feature_df = pd.read_csv(FEATURE_FILE)

    required_entity_columns = [
        "raw_url",
        "decoded_url",
        "semicolonless_entity_count",
        "semicolon_terminated_entity_count",
        "decoded_entities",
        "original_status",
        "decoded_status",
        "original_phishing_probability",
        "decoded_phishing_probability",
        "probability_difference",
        "absolute_probability_difference",
        "prediction_changed",
        "decoded_url_matches",
    ]

    required_feature_columns = [
        "raw_url",
        "features_changed",
        "any_feature_changed",
    ] + [
        f"difference_{feature}" for feature in FEATURES
    ]

    for column in required_entity_columns:
        if column not in entity_df.columns:
            raise ValueError(f"Missing entity column: {column}")

    for column in required_feature_columns:
        if column not in feature_df.columns:
            raise ValueError(f"Missing feature column: {column}")

    # Select only URLs containing semicolonless entities.
    selected = entity_df[
        entity_df["semicolonless_entity_count"] > 0
    ].copy()

    if len(selected) != 4:
        raise ValueError(
            f"Expected 4 records based on Experiment 29, "
            f"but found {len(selected)}. Inspect before proceeding."
        )

    if selected["raw_url"].duplicated().any():
        raise ValueError("Duplicate raw URLs found in selected records.")

    # Match the same URLs with their feature-level analysis.
    feature_columns = (
        ["raw_url", "features_changed", "any_feature_changed"]
        + [f"difference_{feature}" for feature in FEATURES]
    )

    selected_features = feature_df[feature_columns].copy()

    details = selected.merge(
        selected_features,
        on="raw_url",
        how="left",
        validate="one_to_one"
    )

    if details["features_changed"].isna().any():
        raise ValueError("Some selected URLs have no matching feature record.")

    # Save detailed records.
    details.to_csv(DETAILS_OUTPUT, index=False)

    # General experiment summary.
    summary_rows = []

    def add_summary(metric, value):
        summary_rows.append({
            "section": "Overall",
            "metric": metric,
            "value": value
        })

    add_summary("Total semicolonless URL records", len(details))
    add_summary(
        "Total semicolonless entity references",
        int(details["semicolonless_entity_count"].sum())
    )
    add_summary(
        "Total semicolon-terminated entity references",
        int(details["semicolon_terminated_entity_count"].sum())
    )
    add_summary(
        "URLs with unchanged classifications",
        int((details["prediction_changed"] == False).sum())
    )
    add_summary(
        "URLs with changed classifications",
        int(details["prediction_changed"].sum())
    )
    add_summary(
        "URLs with feature changes",
        int(details["any_feature_changed"].sum())
    )
    add_summary(
        "Average absolute phishing-score change (percentage points)",
        round(details["absolute_probability_difference"].mean(), 4)
    )
    add_summary(
        "Average signed phishing-score change (percentage points)",
        round(details["probability_difference"].mean(), 4)
    )
    add_summary(
        "Maximum absolute phishing-score change (percentage points)",
        round(details["absolute_probability_difference"].max(), 4)
    )
    add_summary(
        "Decoded URL matches Experiment 29",
        int(details["decoded_url_matches"].sum())
    )

    # Feature-level summary.
    for feature in FEATURES:
        column = f"difference_{feature}"
        differences = pd.to_numeric(details[column], errors="raise")

        changed_count = int((differences != 0).sum())

        summary_rows.append({
            "section": "Feature analysis",
            "metric": feature,
            "value": (
                f"changed_records={changed_count}/4; "
                f"mean_signed_difference={differences.mean():.4f}; "
                f"mean_absolute_difference={differences.abs().mean():.4f}; "
                f"minimum_difference={differences.min():.4f}; "
                f"maximum_difference={differences.max():.4f}"
            )
        })

    summary_df = pd.DataFrame(summary_rows)
    summary_df.to_csv(SUMMARY_OUTPUT, index=False)

    print("\nEXPERIMENT RESULTS")
    print("-" * 75)
    print(f"Records analysed: {len(details)}")
    print(
        "Semicolonless entity references:",
        int(details["semicolonless_entity_count"].sum())
    )
    print(
        "Classifications unchanged:",
        int((details["prediction_changed"] == False).sum())
    )
    print(
        "Feature changes found:",
        int(details["any_feature_changed"].sum())
    )
    print(
        "Mean absolute probability change:",
        f"{details['absolute_probability_difference'].mean():.4f} percentage points"
    )
    print(
        "Mean signed probability change:",
        f"{details['probability_difference'].mean():.4f} percentage points"
    )

    print("\nFEATURES THAT CHANGED")
    print("-" * 75)

    for feature in FEATURES:
        differences = pd.to_numeric(
            details[f"difference_{feature}"],
            errors="raise"
        )
        changed = int((differences != 0).sum())

        if changed:
            print(
                f"{feature}: {changed}/4 records; "
                f"differences = {differences.tolist()}"
            )

    print("\nOUTPUT FILES")
    print("-" * 75)
    print(DETAILS_OUTPUT.name)
    print(SUMMARY_OUTPUT.name)

    print("\nNo production model, original dataset, or reserved test data modified.")
    print("=" * 75)


if __name__ == "__main__":
    main()
