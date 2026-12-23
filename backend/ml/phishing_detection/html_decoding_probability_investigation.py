
import pandas as pd
from pathlib import Path

# ============================================================
# EXPERIMENT 26
# HTML DECODING PROBABILITY INVESTIGATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "html_decoding_model_impact.csv"

OUTPUT_FILE = BASE_DIR / "html_decoding_probability_investigation.csv"


def main():

    print("\n" + "=" * 75)
    print("EXPERIMENT 26 - PROBABILITY CHANGE INVESTIGATION")
    print("=" * 75)

    if not INPUT_FILE.exists():
        print("\nERROR: Input file not found:", INPUT_FILE)
        return

    df = pd.read_csv(INPUT_FILE)

    required_columns = {
        "raw_url",
        "decoded_url",
        "original_status",
        "decoded_status",
        "original_phishing_probability",
        "decoded_phishing_probability",
        "probability_difference",
        "absolute_probability_difference",
        "prediction_changed"
    }

    if not required_columns.issubset(df.columns):
        print("\nERROR: Required columns are missing.")
        print("Missing:", sorted(required_columns - set(df.columns)))
        return

    # Keep records with successful probability values
    df = df.dropna(
        subset=[
            "original_phishing_probability",
            "decoded_phishing_probability",
            "absolute_probability_difference"
        ]
    ).copy()

    # Sort by absolute probability difference
    df = df.sort_values(
        "absolute_probability_difference",
        ascending=False
    )

    print("\nDATASET INFORMATION")
    print("-" * 75)
    print("Successful records:", len(df))

    print(
        "Records with probability changes:",
        int((df["absolute_probability_difference"] > 0).sum())
    )

    print(
        "Records with unchanged classifications:",
        int((df["prediction_changed"] == False).sum())
    )

    print("\nPROBABILITY DIFFERENCE STATISTICS")
    print("-" * 75)

    print(
        "Mean absolute difference:",
        round(df["absolute_probability_difference"].mean(), 4)
    )

    print(
        "Median absolute difference:",
        round(df["absolute_probability_difference"].median(), 4)
    )

    print(
        "Maximum absolute difference:",
        round(df["absolute_probability_difference"].max(), 4)
    )

    # Display the 20 largest differences
    top_records = df.head(20).copy()

    display_columns = [
        "raw_url",
        "decoded_url",
        "original_status",
        "decoded_status",
        "original_phishing_probability",
        "decoded_phishing_probability",
        "probability_difference",
        "absolute_probability_difference"
    ]

    print("\nTOP 20 URLS WITH LARGEST PROBABILITY DIFFERENCES")
    print("-" * 75)

    print(
        top_records[display_columns].to_string(index=False)
    )

    # Save complete sorted results
    top_records.to_csv(OUTPUT_FILE, index=False)

    print("\nOUTPUT")
    print("-" * 75)
    print("Saved to:", OUTPUT_FILE)

    print("\nIMPORTANT NOTES")
    print("-" * 75)
    print("1. Existing prediction results were analysed.")
    print("2. The production model was not modified.")
    print("3. No predictions were rerun.")
    print("4. Original dataset labels were not treated as verified truth.")
    print("5. No URLs were opened or visited.")

    print("\nEXPERIMENT 26 EXECUTION COMPLETED")
    print("=" * 75)


if __name__ == "__main__":
    main()
