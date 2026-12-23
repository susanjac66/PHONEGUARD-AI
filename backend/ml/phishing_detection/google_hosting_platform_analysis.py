
import pandas as pd
import numpy as np
import tldextract

from urllib.parse import urlparse

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.metrics import confusion_matrix, recall_score

from ml.phishing_detection.feature_extractor import extract_features


DATASET_PATH = "ml/phishing_detection/dataset/PhishFusion.csv"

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

GOOGLE_SERVICES = {
    "Google Docs": ["docs.google.com"],
    "Google Sites": ["sites.google.com"],
    "Google Drive": ["drive.google.com"],
    "Google Firebase Storage": ["firebasestorage.googleapis.com"],
    "Google Cloud Storage": ["storage.googleapis.com"],
    "Google App Engine": ["appspot.com"],
    "Googleusercontent": ["googleusercontent.com"],
    "Google Translate": ["translate.goog"],
    "Google APIs": ["googleapis.com"],
    "Google Static": ["gstatic.com"],
}


def get_hostname(url):
    url = str(url).strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return (urlparse(url).hostname or "").lower().strip(".")


def get_registered_domain(url, extractor):
    hostname = get_hostname(url)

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


def identify_google_service(hostname):
    for service, domains in GOOGLE_SERVICES.items():
        for domain in domains:
            if hostname == domain or hostname.endswith("." + domain):
                return service

    return "Other Google-related service"


def main():
    print("Loading dataset...")

    df = pd.read_csv(DATASET_PATH)
    df = df.drop_duplicates(subset="url").reset_index(drop=True)

    print("Dataset records:", len(df))

    extractor = tldextract.TLDExtract(suffix_list_urls=())

    print("\nExtracting hostnames and registered domains...")

    df["hostname"] = df["url"].apply(get_hostname)

    df["registered_domain"] = df["url"].apply(
        lambda url: get_registered_domain(url, extractor)
    )

    print("\nExtracting 17 original features...")

    features = df["url"].apply(extract_features).apply(pd.Series)
    X = features[FEATURE_COLUMNS]
    y = df["phishing"]

    print("\nRecreating original grouped split...")

    outer_split = GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=42
    )

    train_indices, _ = next(
        outer_split.split(
            df,
            y,
            groups=df["registered_domain"]
        )
    )

    training_pool = df.iloc[train_indices].copy().reset_index(drop=True)
    X_pool = X.iloc[train_indices].reset_index(drop=True)
    y_pool = y.iloc[train_indices].reset_index(drop=True)
    groups = training_pool["registered_domain"]

    cross_validator = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42
    )

    print("\nAnalysing Fold 1...")

    fold_splits = list(
        cross_validator.split(X_pool, y_pool, groups)
    )

    train_indices_fold, validation_indices_fold = fold_splits[0]

    X_train = X_pool.iloc[train_indices_fold]
    y_train = y_pool.iloc[train_indices_fold]

    validation = training_pool.iloc[validation_indices_fold].copy()
    X_validation = X_pool.iloc[validation_indices_fold]

    print("Training temporary Random Forest model...")

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=2
    )

    model.fit(X_train, y_train)

    predictions = model.predict(X_validation)

    validation["prediction"] = predictions
    validation["hostname"] = validation["url"].apply(get_hostname)

    validation["google_service"] = validation["hostname"].apply(
        identify_google_service
    )

    print("\n" + "=" * 100)
    print("GOOGLE HOSTING PLATFORM ANALYSIS - FOLD 1")
    print("=" * 100)

    google_data = validation[
        validation["google_service"] != "Other Google-related service"
    ].copy()

    # Include other Google-related services identified by registered domain.
    google_domains = [
        "google.com",
        "googleusercontent.com",
        "translate.goog",
        "blogspot.com",
        "appspot.com",
        "googleapis.com",
        "gstatic.com",
        "googlesyndication.com",
    ]

    other_google = validation[
        validation["registered_domain"].apply(
            lambda domain: any(
                domain == item or domain.endswith("." + item)
                for item in google_domains
            )
        )
    ].copy()

    other_google["google_service"] = other_google["hostname"].apply(
        identify_google_service
    )

    google_data = pd.concat(
        [google_data, other_google]
    ).drop_duplicates(subset="url")

    print("\nGoogle-related URL count:", len(google_data))

    print("\nSERVICE-WISE RESULTS")
    print("-" * 100)

    results = []

    for service, group in google_data.groupby("google_service"):
        actual = group["phishing"]
        predicted = group["prediction"]

        phishing_count = int((actual == 1).sum())
        legitimate_count = int((actual == 0).sum())

        true_positive = int(
            ((actual == 1) & (predicted == 1)).sum()
        )

        false_negative = int(
            ((actual == 1) & (predicted == 0)).sum()
        )

        false_positive = int(
            ((actual == 0) & (predicted == 1)).sum()
        )

        if phishing_count:
            recall = true_positive / phishing_count * 100
        else:
            recall = np.nan

        results.append({
            "Service": service,
            "Total URLs": len(group),
            "Legitimate": legitimate_count,
            "Phishing": phishing_count,
            "Detected phishing": true_positive,
            "Missed phishing": false_negative,
            "False positives": false_positive,
            "Phishing recall (%)": round(recall, 2)
            if not np.isnan(recall) else np.nan,
        })

    results_df = pd.DataFrame(results)

    if not results_df.empty:
        print(
            results_df.sort_values(
                "Total URLs",
                ascending=False
            ).to_string(index=False)
        )

    print("\nTOP HOSTNAMES WITH MISSED PHISHING URLS")
    print("-" * 100)

    missed = google_data[
        (google_data["phishing"] == 1)
        & (google_data["prediction"] == 0)
    ]

    print(
        missed["hostname"]
        .value_counts()
        .head(15)
        .to_string()
    )

    print("\nMISSED PHISHING URL EXAMPLES")
    print("-" * 100)

    for url in missed["url"].head(15):
        print("-", url)

    print("\n" + "=" * 100)
    print("EXPERIMENT 18 COMPLETED")
    print("=" * 100)
    print("Fold 1 only.")
    print("Reserved final test set was NOT used.")
    print("Production phishing model was NOT changed.")


if __name__ == "__main__":
    main()
