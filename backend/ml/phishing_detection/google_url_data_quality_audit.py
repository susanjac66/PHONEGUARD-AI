
import html
import re
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd


# ============================================================
# EXPERIMENT 22
# GOOGLE-HOSTED URL ENCODING AND DATA QUALITY AUDIT
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "google_dataset_label_audit.csv"
OUTPUT_FILE = BASE_DIR / "google_url_data_quality_audit.csv"


def get_hostname(url):
    """Extract hostname safely without visiting the URL."""
    try:
        return urlsplit(url).hostname or ""
    except (ValueError, TypeError):
        return ""


def main():

    print("\n" + "=" * 75)
    print("EXPERIMENT 22 - GOOGLE-HOSTED URL DATA QUALITY AUDIT")
    print("=" * 75)

    # --------------------------------------------------------
    # 1. Load the Experiment 19 audit dataset
    # --------------------------------------------------------

    if not INPUT_FILE.exists():
        print("\nERROR: Input file not found:")
        print(INPUT_FILE)
        return

    df = pd.read_csv(INPUT_FILE)

    required_columns = {"url", "phishing"}

    if not required_columns.issubset(df.columns):
        print("\nERROR: Required columns are missing.")
        print("Required:", sorted(required_columns))
        print("Available:", df.columns.tolist())
        return

    print("\nDATASET INFORMATION")
    print("-" * 75)
    print("Input file:", INPUT_FILE.name)
    print("Total records:", len(df))

    # Work on a separate copy. Do not modify the source dataset.
    audit = df.copy()

    audit["raw_url"] = audit["url"].fillna("").astype(str)

    # --------------------------------------------------------
    # 2. Normalize only HTML entities and surrounding whitespace
    # --------------------------------------------------------

    audit["normalized_url"] = audit["raw_url"].apply(
        lambda value: html.unescape(value).strip()
    )

    audit["normalization_changed"] = (
        audit["raw_url"] != audit["normalized_url"]
    )

    # --------------------------------------------------------
    # 3. Detect HTML entities
    # --------------------------------------------------------

    html_entity_pattern = (
        r"&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);"
    )

    audit["has_html_entity"] = audit["raw_url"].str.contains(
        html_entity_pattern,
        case=False,
        regex=True,
        na=False
    )

    # --------------------------------------------------------
    # 4. Detect percent-encoded characters
    # --------------------------------------------------------

    audit["percent_encoded_count"] = audit["raw_url"].str.count(
        r"%[0-9a-fA-F]{2}"
    )

    audit["has_percent_encoding"] = (
        audit["percent_encoded_count"] > 0
    )

    audit["has_encoded_greater_than"] = audit["raw_url"].str.contains(
        r"%3[eE]",
        regex=True,
        na=False
    )

    audit["has_encoded_quote"] = audit["raw_url"].str.contains(
        r"%(?:22|27)",
        case=False,
        regex=True,
        na=False
    )

    # --------------------------------------------------------
    # 5. Detect unusual trailing characters
    # --------------------------------------------------------

    trimmed_urls = audit["raw_url"].str.rstrip()

    audit["has_unusual_trailing_character"] = trimmed_urls.str.endswith(
        ("'", '"', ">", "<")
    )

    audit["has_whitespace"] = audit["raw_url"].str.contains(
        r"\s",
        regex=True,
        na=False
    )

    # --------------------------------------------------------
    # 6. Check whether a hostname can be extracted
    # --------------------------------------------------------

    audit["extracted_hostname"] = audit["normalized_url"].apply(
        get_hostname
    )

    audit["hostname_missing_or_invalid"] = (
        audit["extracted_hostname"] == ""
    )

    # --------------------------------------------------------
    # 7. Compare duplicate URLs before and after normalization
    # --------------------------------------------------------

    non_empty = audit[audit["raw_url"].str.strip() != ""]

    raw_duplicate_mask = non_empty["raw_url"].duplicated(
        keep=False
    )

    normalized_duplicate_mask = non_empty[
        "normalized_url"
    ].duplicated(keep=False)

    raw_duplicate_records = int(raw_duplicate_mask.sum())

    normalized_duplicate_records = int(
        normalized_duplicate_mask.sum()
    )

    raw_duplicate_groups = int(
        non_empty.loc[raw_duplicate_mask, "raw_url"].nunique()
    )

    normalized_duplicate_groups = int(
        non_empty.loc[
            normalized_duplicate_mask, "normalized_url"
        ].nunique()
    )

    # Different raw strings that become the same normalized URL.
    raw_variants_per_normalized_url = (
        non_empty.groupby("normalized_url")["raw_url"].nunique()
    )

    normalization_collision_groups = int(
        (raw_variants_per_normalized_url > 1).sum()
    )

    # --------------------------------------------------------
    # 8. Check for conflicting labels after normalization
    # --------------------------------------------------------

    valid_label_rows = non_empty.dropna(
        subset=["phishing"]
    )

    label_counts_per_normalized_url = (
        valid_label_rows.groupby("normalized_url")["phishing"].nunique()
    )

    conflicting_label_groups = int(
        (label_counts_per_normalized_url > 1).sum()
    )

    # --------------------------------------------------------
    # 9. Print audit summary
    # --------------------------------------------------------

    print("\nURL ENCODING AND FORMATTING RESULTS")
    print("-" * 75)

    print(
        "URLs containing HTML entities:",
        int(audit["has_html_entity"].sum())
    )

    print(
        "URLs containing percent encoding:",
        int(audit["has_percent_encoding"].sum())
    )

    print(
        "URLs containing encoded greater-than (%3E):",
        int(audit["has_encoded_greater_than"].sum())
    )

    print(
        "URLs containing encoded quotes (%22 or %27):",
        int(audit["has_encoded_quote"].sum())
    )

    print(
        "URLs with unusual trailing characters:",
        int(audit["has_unusual_trailing_character"].sum())
    )

    print(
        "URLs containing whitespace:",
        int(audit["has_whitespace"].sum())
    )

    print(
        "URLs with missing or invalid hostname:",
        int(audit["hostname_missing_or_invalid"].sum())
    )

    print(
        "URLs changed by HTML decoding or whitespace trimming:",
        int(audit["normalization_changed"].sum())
    )

    print("\nDUPLICATE ANALYSIS")
    print("-" * 75)

    print("Unique non-empty raw URLs:", non_empty["raw_url"].nunique())

    print(
        "Unique normalized URLs:",
        non_empty["normalized_url"].nunique()
    )

    print("Raw duplicate groups:", raw_duplicate_groups)

    print(
        "Records in raw duplicate groups:",
        raw_duplicate_records
    )

    print(
        "Normalized duplicate groups:",
        normalized_duplicate_groups
    )

    print(
        "Records in normalized duplicate groups:",
        normalized_duplicate_records
    )

    print(
        "Normalization collision groups:",
        normalization_collision_groups
    )

    print(
        "Normalized URL groups with conflicting labels:",
        conflicting_label_groups
    )

    # --------------------------------------------------------
    # 10. Label distribution
    # --------------------------------------------------------

    print("\nLABEL DISTRIBUTION")
    print("-" * 75)

    print(audit["phishing"].value_counts(dropna=False).to_string())

    # --------------------------------------------------------
    # 11. Domain-wise analysis, if available
    # --------------------------------------------------------

    if "registered_domain" in audit.columns:

        print("\nRESULTS BY REGISTERED DOMAIN")
        print("-" * 75)

        domain_table = pd.crosstab(
            audit["registered_domain"],
            audit["phishing"],
            dropna=False
        )

        print(domain_table.to_string())

    # --------------------------------------------------------
    # 12. Display examples of URLs containing HTML entities
    # --------------------------------------------------------

    print("\nHTML ENTITY EXAMPLES")
    print("-" * 75)

    entity_examples = audit[
        audit["has_html_entity"]
    ][["raw_url", "normalized_url", "phishing"]].head(10)

    if entity_examples.empty:
        print("No HTML entity examples found.")
    else:
        print(entity_examples.to_string(index=False))

    # --------------------------------------------------------
    # 13. Save a separate audit output
    # --------------------------------------------------------

    output_columns = [
        "raw_url",
        "normalized_url",
        "phishing",
        "normalization_changed",
        "has_html_entity",
        "percent_encoded_count",
        "has_percent_encoding",
        "has_encoded_greater_than",
        "has_encoded_quote",
        "has_unusual_trailing_character",
        "has_whitespace",
        "extracted_hostname",
        "hostname_missing_or_invalid",
    ]

    if "registered_domain" in audit.columns:
        output_columns.append("registered_domain")

    audit[output_columns].to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\nOUTPUT")
    print("-" * 75)
    print("Audit CSV saved successfully:")
    print(OUTPUT_FILE)

    print("\nIMPORTANT NOTES")
    print("-" * 75)
    print("1. The original dataset was not modified.")
    print("2. The production phishing model was not modified.")
    print("3. URLs were not opened or visited.")
    print("4. HTML decoding was used only for comparison.")
    print("5. No dataset labels were corrected or changed.")

    print("\nEXPERIMENT 22 AUDIT COMPLETED")
    print("=" * 75)


if __name__ == "__main__":
    main()
