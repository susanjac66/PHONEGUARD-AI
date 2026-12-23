
from pathlib import Path
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent

ENTITY_FILE = BASE_DIR / "experiment29_comprehensive_entity_details.csv"
FEATURE_FILE = BASE_DIR / "html_decoding_feature_details.csv"

DETAILS_OUTPUT = BASE_DIR / "experiment31_entity_type_details.csv"
SUMMARY_OUTPUT = BASE_DIR / "experiment31_entity_type_summary.csv"


def main():
    print("=" * 75)
    print("EXPERIMENT 31 - HTML ENTITY TYPE COMPARISON")
    print("=" * 75)

    if not ENTITY_FILE.exists() or not FEATURE_FILE.exists():
        raise FileNotFoundError("Required input files are missing.")

    entity_df = pd.read_csv(ENTITY_FILE)
    feature_df = pd.read_csv(FEATURE_FILE)

    required_entity = [
        "raw_url",
        "semicolonless_entity_count",
        "semicolon_terminated_entity_count",
        "absolute_probability_difference",
        "prediction_changed",
    ]

    required_feature = ["raw_url", "any_feature_changed"]

    for column in required_entity:
        if column not in entity_df.columns:
            raise ValueError(f"Missing entity column: {column}")

    for column in required_feature:
        if column not in feature_df.columns:
            raise ValueError(f"Missing feature column: {column}")

    if entity_df["raw_url"].duplicated().any():
        raise ValueError("Duplicate URLs in entity data.")

    if feature_df["raw_url"].duplicated().any():
        raise ValueError("Duplicate URLs in feature data.")

    df = entity_df.merge(
        feature_df[required_feature],
        on="raw_url",
        how="left",
        validate="one_to_one"
    )

    if df["any_feature_changed"].isna().any():
        raise ValueError("Some URLs have no matching feature record.")

    df["entity_group"] = "Neither"

    semicolonless = df["semicolonless_entity_count"] > 0
    terminated = df["semicolon_terminated_entity_count"] > 0

    df.loc[
        semicolonless & ~terminated,
        "entity_group"
    ] = "Semicolonless only"

    df.loc[
        ~semicolonless & terminated,
        "entity_group"
    ] = "Semicolon-terminated only"

    df.loc[
        semicolonless & terminated,
        "entity_group"
    ] = "Both types"

    df.to_csv(DETAILS_OUTPUT, index=False)

    summary = (
        df.groupby("entity_group")
        .agg(
            records=("raw_url", "size"),
            semicolonless_refs=("semicolonless_entity_count", "sum"),
            terminated_refs=("semicolon_terminated_entity_count", "sum"),
            mean_abs_score_change=("absolute_probability_difference", "mean"),
            median_abs_score_change=("absolute_probability_difference", "median"),
            max_abs_score_change=("absolute_probability_difference", "max"),
            class_changes=("prediction_changed", "sum"),
            feature_changes=("any_feature_changed", "sum"),
        )
        .reset_index()
    )

    summary.to_csv(SUMMARY_OUTPUT, index=False)

    print("\nENTITY GROUP COMPARISON")
    print("-" * 75)
    print(summary.to_string(index=False))

    print("\nTOTAL RECORDS:", len(df))
    print(
        "TOTAL SEMICOLONLESS REFERENCES:",
        int(df["semicolonless_entity_count"].sum())
    )
    print(
        "TOTAL SEMICOLON-TERMINATED REFERENCES:",
        int(df["semicolon_terminated_entity_count"].sum())
    )

    print("\nOUTPUT FILES")
    print("-" * 75)
    print(DETAILS_OUTPUT.name)
    print(SUMMARY_OUTPUT.name)

    print("\nNo production model or original dataset modified.")
    print("=" * 75)


if __name__ == "__main__":
    main()
