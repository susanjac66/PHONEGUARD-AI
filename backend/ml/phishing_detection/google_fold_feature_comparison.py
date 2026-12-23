
import pandas as pd
import numpy as np
import tldextract

from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold

from ml.phishing_detection.feature_extractor import extract_features


DATASET_PATH = "ml/phishing_detection/dataset/PhishFusion.csv"

GOOGLE_DOMAINS = [
    "google.com",
    "googleusercontent.com",
    "translate.goog",
    "blogspot.com",
    "appspot.com",
    "googleapis.com",
    "gstatic.com",
    "googlesyndication.com",
]

FEATURE_COLUMNS = [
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


def get_registered_domain(url, extractor):
    url = str(url).strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    from urllib.parse import urlparse

    hostname = (urlparse(url).hostname or "").lower().strip(".")

    if not hostname:
        return ""

    try:
        import ipaddress
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass

    result = extractor(hostname)

    if result.domain and result.suffix:
        return f"{result.domain}.{result.suffix}"

    return hostname


def is_google_related(domain):
    return any(
        domain == google_domain
        or domain.endswith("." + google_domain)
        for google_domain in GOOGLE_DOMAINS
    )


def main():
    print("Loading original dataset...")

    df = pd.read_csv(DATASET_PATH)
    df = df.drop_duplicates(subset="url").reset_index(drop=True)

    print("Dataset records:", len(df))

    print("\nExtracting registered domains...")

    extractor = tldextract.TLDExtract(suffix_list_urls=())

    df["registered_domain"] = df["url"].apply(
        lambda url: get_registered_domain(url, extractor)
    )

    df["is_google_related"] = df["registered_domain"].apply(
        is_google_related
    )

    print("\nExtracting original 17 features...")

    feature_data = df["url"].apply(extract_features).apply(pd.Series)
    df[FEATURE_COLUMNS] = feature_data[FEATURE_COLUMNS]

    print("\nRecreating original grouped split...")

    outer_split = GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=42
    )

    train_indices, _ = next(
        outer_split.split(
            df,
            df["phishing"],
            groups=df["registered_domain"]
        )
    )

    training_pool = df.iloc[train_indices].reset_index(drop=True)

    X = training_pool[FEATURE_COLUMNS]
    y = training_pool["phishing"]
    groups = training_pool["registered_domain"]

    cross_validator = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42
    )

    print("\nComparing Google-related URL features...")

    selected_folds = [1, 3, 5]

    for fold_number, (_, validation_indices) in enumerate(
        cross_validator.split(X, y, groups),
        start=1
    ):
        if fold_number not in selected_folds:
            continue

        fold = training_pool.iloc[validation_indices].copy()

        google = fold[fold["is_google_related"]].copy()

        print("\n" + "=" * 90)
        print(f"FOLD {fold_number} - GOOGLE-RELATED URL FEATURE ANALYSIS")
        print("=" * 90)

        print("Google-related URLs:", len(google))
        print("Legitimate URLs:", int((google["phishing"] == 0).sum()))
        print("Phishing URLs:", int((google["phishing"] == 1).sum()))

        if google.empty:
            print("No Google-related URLs in this fold.")
            continue

        print("\nFEATURE COMPARISON")
        print("-" * 90)

        summary = google.groupby("phishing")[FEATURE_COLUMNS].mean().T

        summary.columns = [
            "Legitimate" if label == 0 else "Phishing"
            for label in summary.columns
        ]

        print(summary.round(3).to_string())

        print("\nHTTPS DISTRIBUTION")

        https_summary = pd.crosstab(
            google["phishing"],
            google["https_used"],
            normalize="index"
        ) * 100

        print(https_summary.round(2).to_string())

        print("\nMOST COMMON REGISTERED DOMAINS")

        print(
            google["registered_domain"]
            .value_counts()
            .head(10)
            .to_string()
        )

        print("\nMOST COMMON HOSTNAMES")

        from urllib.parse import urlparse

        google["hostname"] = google["url"].apply(
            lambda url: urlparse(
                url if str(url).startswith(("http://", "https://"))
                else "http://" + str(url)
            ).hostname or ""
        )

        print(
            google["hostname"]
            .value_counts()
            .head(10)
            .to_string()
        )

        print("\nURL EXAMPLES")

        for label, label_name in [(0, "LEGITIMATE"), (1, "PHISHING")]:
            examples = google[google["phishing"] == label]["url"].head(5)

            print(f"\n{label_name} examples:")

            for url in examples:
                print("-", url)

    print("\n" + "=" * 90)
    print("EXPERIMENT 17 COMPLETED")
    print("=" * 90)
    print("Compared Google-related URL features across folds 1, 3 and 5.")
    print("No model was trained or modified.")
    print("Production phishing model was NOT changed.")


if __name__ == "__main__":
    main()
