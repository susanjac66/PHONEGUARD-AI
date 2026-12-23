
import re
import pandas as pd
import tldextract

from urllib.parse import urlparse

from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold
)

from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import confusion_matrix

from ml.phishing_detection.feature_extractor import extract_features


# ==================================================
# CONFIGURATION
# ==================================================

DATASET_PATH = "ml/phishing_detection/dataset/PhishFusion.csv"

domain_extractor = tldextract.TLDExtract(
    suffix_list_urls=()
)

GOOGLE_DOMAINS = [
    "google.com",
    "googleusercontent.com",
    "translate.goog",
    "blogspot.com",
    "appspot.com",
    "googleapis.com",
    "gstatic.com",
    "googlesyndication.com"
]


# ==================================================
# REGISTERED DOMAIN EXTRACTION
# ==================================================

def get_registered_domain(url):

    url = str(url).strip()

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url
    ):
        url = "http://" + url

    hostname = urlparse(url).hostname or ""

    if not hostname:
        return ""

    domain_info = domain_extractor(hostname)

    return (
        domain_info.top_domain_under_public_suffix
        or hostname
    )


def is_google_related(domain):

    return any(
        domain == item or domain.endswith("." + item)
        for item in GOOGLE_DOMAINS
    )


# ==================================================
# LOAD DATASET
# ==================================================

print("Loading dataset...")

df = pd.read_csv(DATASET_PATH)

df = df.drop_duplicates(subset=["url"])
df = df.dropna(subset=["url", "phishing"])
df = df.reset_index(drop=True)

df["phishing"] = df["phishing"].astype(int)

print("Dataset records:", len(df))


# ==================================================
# EXTRACT DOMAINS AND FEATURES
# ==================================================

print("\nExtracting registered domains...")

df["registered_domain"] = df["url"].apply(
    get_registered_domain
)

df = df[
    df["registered_domain"] != ""
].reset_index(drop=True)

df["google_related"] = (
    df["registered_domain"].apply(
        is_google_related
    )
)

print("\nExtracting original 17 features...")

X = pd.DataFrame(
    [extract_features(url) for url in df["url"]]
)

y = df["phishing"]
groups = df["registered_domain"]


# ==================================================
# RECREATE ORIGINAL OUTER SPLIT
# ==================================================

print("\nRecreating original grouped split...")

outer_split = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_val_idx, test_idx = next(
    outer_split.split(X, y, groups)
)

X_train_val = X.iloc[
    train_val_idx
].reset_index(drop=True)

y_train_val = y.iloc[
    train_val_idx
].reset_index(drop=True)

groups_train_val = groups.iloc[
    train_val_idx
].reset_index(drop=True)

df_train_val = df.iloc[
    train_val_idx
].reset_index(drop=True)


# ==================================================
# FIVE-FOLD CROSS VALIDATION
# ==================================================

cross_validator = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

fold_splits = list(
    cross_validator.split(
        X_train_val,
        y_train_val,
        groups_train_val
    )
)


# ==================================================
# ANALYSE EVERY FOLD
# ==================================================

results = []

print("\n" + "=" * 85)
print("CROSS-FOLD DOMAIN AND ERROR ANALYSIS")
print("=" * 85)

for fold_number, (train_idx, val_idx) in enumerate(
    fold_splits,
    start=1
):

    print("\n" + "-" * 85)
    print(f"FOLD {fold_number}")
    print("-" * 85)

    X_train = X_train_val.iloc[train_idx]
    X_val = X_train_val.iloc[val_idx]

    y_train = y_train_val.iloc[train_idx]
    y_val = y_train_val.iloc[val_idx]

    df_val = df_train_val.iloc[
        val_idx
    ].copy()

    # Class distribution
    legitimate = int((y_val == 0).sum())
    phishing = int((y_val == 1).sum())

    # Google-related distribution
    google_count = int(
        df_val["google_related"].sum()
    )

    google_phishing = int(
        (
            df_val["google_related"] &
            (df_val["phishing"] == 1)
        ).sum()
    )

    google_legitimate = int(
        (
            df_val["google_related"] &
            (df_val["phishing"] == 0)
        ).sum()
    )

    print("Validation URLs:", len(val_idx))
    print("Legitimate:", legitimate)
    print("Phishing:", phishing)

    print(
        "Unique registered domains:",
        groups_train_val.iloc[val_idx].nunique()
    )

    print("Google-related URLs:", google_count)
    print("Google-related legitimate:", google_legitimate)
    print("Google-related phishing:", google_phishing)

    if phishing > 0:

        print(
            "Google share of phishing:",
            round(
                google_phishing / phishing * 100,
                2
            ),
            "%"
        )

    # Train model
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=2
    )

    print("\nTraining model...")

    model.fit(X_train, y_train)

    predictions = model.predict(X_val)

    df_val["actual"] = y_val.to_numpy()
    df_val["predicted"] = predictions

    # Overall confusion matrix
    tn, fp, fn, tp = confusion_matrix(
        y_val,
        predictions,
        labels=[0, 1]
    ).ravel()

    recall = (
        tp / (tp + fn) * 100
        if (tp + fn) > 0
        else 0
    )

    precision = (
        tp / (tp + fp) * 100
        if (tp + fp) > 0
        else 0
    )

    accuracy = (
        (tp + tn) / len(y_val) * 100
    )

    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0
    )

    # Google-specific confusion matrix
    google_df = df_val[
        df_val["google_related"]
    ]

    google_tp = int(
        (
            (google_df["actual"] == 1) &
            (google_df["predicted"] == 1)
        ).sum()
    )

    google_fn = int(
        (
            (google_df["actual"] == 1) &
            (google_df["predicted"] == 0)
        ).sum()
    )

    google_tn = int(
        (
            (google_df["actual"] == 0) &
            (google_df["predicted"] == 0)
        ).sum()
    )

    google_fp = int(
        (
            (google_df["actual"] == 0) &
            (google_df["predicted"] == 1)
        ).sum()
    )

    google_recall = (
        google_tp / (google_tp + google_fn) * 100
        if (google_tp + google_fn) > 0
        else None
    )

    non_google_df = df_val[
        ~df_val["google_related"]
    ]

    non_google_tp = int(
        (
            (non_google_df["actual"] == 1) &
            (non_google_df["predicted"] == 1)
        ).sum()
    )

    non_google_fn = int(
        (
            (non_google_df["actual"] == 1) &
            (non_google_df["predicted"] == 0)
        ).sum()
    )

    non_google_recall = (
        non_google_tp /
        (non_google_tp + non_google_fn) * 100
        if (non_google_tp + non_google_fn) > 0
        else None
    )

    print("\nOverall results:")
    print(f"Accuracy: {accuracy:.2f}%")
    print(f"Precision: {precision:.2f}%")
    print(f"Recall: {recall:.2f}%")
    print(f"F1-score: {f1:.2f}%")

    print("\nOverall confusion matrix:")
    print([[tn, fp], [fn, tp]])

    print("\nGoogle-related results:")
    print("True positives:", google_tp)
    print("False negatives:", google_fn)
    print("True negatives:", google_tn)
    print("False positives:", google_fp)

    if google_recall is not None:

        print(
            f"Google-related phishing recall: "
            f"{google_recall:.2f}%"
        )

    if non_google_recall is not None:

        print(
            f"Non-Google phishing recall: "
            f"{non_google_recall:.2f}%"
        )

    # Most common false-negative domains
    false_negatives = df_val[
        (df_val["actual"] == 1) &
        (df_val["predicted"] == 0)
    ]

    print("\nTop five false-negative domains:")

    if len(false_negatives) > 0:

        print(
            false_negatives[
                "registered_domain"
            ].value_counts().head(5).to_string()
        )

    else:

        print("No false negatives.")

    results.append({
        "Fold": fold_number,
        "Accuracy (%)": round(accuracy, 2),
        "Precision (%)": round(precision, 2),
        "Recall (%)": round(recall, 2),
        "F1 (%)": round(f1, 2),
        "False negatives": fn,
        "Google URLs": google_count,
        "Google phishing": google_phishing,
        "Google false negatives": google_fn,
        "Google recall (%)": (
            round(google_recall, 2)
            if google_recall is not None
            else None
        ),
        "Non-Google recall (%)": (
            round(non_google_recall, 2)
            if non_google_recall is not None
            else None
        )
    })


# ==================================================
# FINAL COMPARISON
# ==================================================

print("\n" + "=" * 100)
print("FINAL CROSS-FOLD COMPARISON")
print("=" * 100)

results_df = pd.DataFrame(results)

print(
    results_df.to_string(index=False)
)

print("\n" + "=" * 100)
print("EXPERIMENT 16 COMPLETED")
print("=" * 100)

print("Five folds analysed:", len(results_df))
print("Reserved final test set was NOT used.")
print("Production phishing model was NOT changed.")
