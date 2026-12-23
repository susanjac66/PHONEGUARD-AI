
import html
from pathlib import Path

import pandas as pd

from ml.phishing_detection.predict import predict_url


# ============================================================
# EXPERIMENT 23
# IMPACT OF HTML ENTITY DECODING ON PHISHING DETECTION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "google_dataset_label_audit.csv"
OUTPUT_FILE = BASE_DIR / "html_decoding_model_impact.csv"


def get_prediction(url):
    """
    Use the existing production prediction function.
    Do not retrain or modify the production model.
    """
    try:
        result = predict_url(url)

        return {
            "prediction": result["prediction"],
            "status": result["status"],
            "phishing_probability": result["phishing_probability"],
            "error": ""
        }

    except Exception as error:
        return {
            "prediction": None,
            "status": "ERROR",
            "phishing_probability": None,
            "error": str(error)
        }


def main():

    print("\n" + "=" * 75)
    print("EXPERIMENT 23 - HTML DECODING MODEL IMPACT")
    print("=" * 75)

    # --------------------------------------------------------
    # 1. Load the Google-hosted URL dataset
    # --------------------------------------------------------

    if not INPUT_FILE.exists():
        print("\nERROR: Input dataset not found:")
        print(INPUT_FILE)
        return

    df = pd.read_csv(INPUT_FILE)

    required_columns = {"url", "phishing"}

    if not required_columns.issubset(df.columns):
        print("\nERROR: Required columns are missing.")
        print("Required:", sorted(required_columns))
        print("Available:", df.columns.tolist())
        return

    df = df.copy()

    df["raw_url"] = df["url"].fillna("").astype(str)

    print("\nDATASET INFORMATION")
    print("-" * 75)
    print("Input file:", INPUT_FILE.name)
    print("Total records:", len(df))

    # --------------------------------------------------------
    # 2. Create HTML-decoded URL versions
    # --------------------------------------------------------

    df["decoded_url"] = df["raw_url"].apply(
        lambda value: html.unescape(value).strip()
    )

    df["normalization_changed"] = (
        df["raw_url"].str.strip() != df["decoded_url"]
    )

    print(
        "URLs changed by HTML decoding:",
        int(df["normalization_changed"].sum())
    )

    # --------------------------------------------------------
    # 3. Run the production model on original URLs
    # --------------------------------------------------------

    print("\nRunning predictions on original URLs...")

    original_results = [
        get_prediction(url)
        for url in df["raw_url"]
    ]

    original_results = pd.DataFrame(original_results)

    # --------------------------------------------------------
    # 4. Run the same production model on decoded URLs
    # --------------------------------------------------------

    print("Running predictions on HTML-decoded URLs...")

    decoded_results = [
        get_prediction(url)
        for url in df["decoded_url"]
    ]

    decoded_results = pd.DataFrame(decoded_results)

    # --------------------------------------------------------
    # 5. Combine results
    # --------------------------------------------------------

    original_results = original_results.add_prefix("original_")
    decoded_results = decoded_results.add_prefix("decoded_")

    results = pd.concat(
        [
            df.reset_index(drop=True),
            original_results.reset_index(drop=True),
            decoded_results.reset_index(drop=True)
        ],
        axis=1
    )

    # --------------------------------------------------------
    # 6. Compare predictions and probabilities
    # --------------------------------------------------------

    results["prediction_changed"] = (
        results["original_prediction"]
        != results["decoded_prediction"]
    )

    results["probability_difference"] = (
        results["decoded_phishing_probability"]
        - results["original_phishing_probability"]
    )

    results["absolute_probability_difference"] = (
        results["probability_difference"].abs()
    )

    # Only compare rows where both predictions succeeded.
    valid_results = results[
        results["original_prediction"].notna()
        & results["decoded_prediction"].notna()
    ].copy()

    changed_urls = valid_results[
        valid_results["prediction_changed"]
    ]

    # --------------------------------------------------------
    # 7. Summary
    # --------------------------------------------------------

    print("\nMODEL COMPARISON SUMMARY")
    print("-" * 75)

    print("Total dataset records:", len(results))
    print("Successful paired predictions:", len(valid_results))

    print(
        "Records with prediction errors:",
        len(results) - len(valid_results)
    )

    print(
        "URLs changed by HTML decoding:",
        int(results["normalization_changed"].sum())
    )

    print(
        "Prediction changes after decoding:",
        len(changed_urls)
    )

    if len(valid_results) > 0:

        print(
            "Prediction change percentage:",
            round(
                len(changed_urls) / len(valid_results) * 100,
                2
            ),
            "%"
        )

        print(
            "Mean absolute probability difference:",
            round(
                valid_results[
                    "absolute_probability_difference"
                ].mean(),
                2
            ),
            "percentage points"
        )

        print(
            "Maximum absolute probability difference:",
            round(
                valid_results[
                    "absolute_probability_difference"
                ].max(),
                2
            ),
            "percentage points"
        )

    # --------------------------------------------------------
    # 8. Prediction distribution
    # --------------------------------------------------------

    print("\nORIGINAL URL PREDICTION DISTRIBUTION")
    print("-" * 75)

    print(
        valid_results["original_status"]
        .value_counts()
        .to_string()
    )

    print("\nDECODED URL PREDICTION DISTRIBUTION")
    print("-" * 75)

    print(
        valid_results["decoded_status"]
        .value_counts()
        .to_string()
    )

    # --------------------------------------------------------
    # 9. Show examples where predictions changed
    # --------------------------------------------------------

    print("\nEXAMPLES OF CHANGED PREDICTIONS")
    print("-" * 75)

    if changed_urls.empty:
        print("No prediction changes were observed.")
    else:

        example_columns = [
            "raw_url",
            "decoded_url",
            "original_status",
            "decoded_status",
            "original_phishing_probability",
            "decoded_phishing_probability",
            "probability_difference"
        ]

        print(
            changed_urls[example_columns]
            .head(10)
            .to_string(index=False)
        )

    # --------------------------------------------------------
    # 10. Save separate experiment output
    # --------------------------------------------------------

    output_columns = [
        "raw_url",
        "decoded_url",
        "phishing",
        "normalization_changed",
        "original_prediction",
        "original_status",
        "original_phishing_probability",
        "decoded_prediction",
        "decoded_status",
        "decoded_phishing_probability",
        "prediction_changed",
        "probability_difference",
        "absolute_probability_difference",
        "original_error",
        "decoded_error"
    ]

    if "registered_domain" in results.columns:
        output_columns.append("registered_domain")

    results[output_columns].to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\nOUTPUT")
    print("-" * 75)
    print("Results saved to:")
    print(OUTPUT_FILE)

    print("\nIMPORTANT NOTES")
    print("-" * 75)
    print("1. The existing production prediction function was used.")
    print("2. The trained model was not retrained or modified.")
    print("3. The original dataset was not modified.")
    print("4. Dataset labels were not treated as independently verified truth.")
    print("5. Only HTML decoding and surrounding whitespace trimming were applied.")
    print("6. URLs were not opened or visited.")

    print("\nEXPERIMENT 23 EXECUTION COMPLETED")
    print("=" * 75)


if __name__ == "__main__":
    main()
