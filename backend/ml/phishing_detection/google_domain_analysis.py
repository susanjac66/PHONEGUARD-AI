
import re
import pandas as pd
import tldextract

from urllib.parse import urlparse

from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold
)

from sklearn.ensemble import RandomForestClassifier

from ml.phishing_detection.feature_extractor import extract_features


# ==================================================
# CONFIGURATION
# ==================================================

DATASET_PATH = "ml/phishing_detection/dataset/PhishFusion.csv"

domain_extractor = tldextract.TLDExtract(
    suffix_list_urls=()
)


# ==================================================
# REGISTERED DOMAIN EXTRACTION
# ==================================================

def get_registered_domain(url):

    url = str(url).strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    hostname = urlparse(url).hostname or ""

    if not hostname:
        return ""

    domain_info = domain_extractor(hostname)

    return (
        domain_info.top_domain_under_public_suffix
        or hostname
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
# EXTRACT DOMAINS
# ==================================================

print("\nExtracting registered domains...")

df["registered_domain"] = df["url"].apply(
    get_registered_domain
)

df = df[
    df["registered_domain"] != ""
].reset_index(drop=True)


# ==================================================
# CREATE FEATURES
# ==================================================

print("\nExtracting original 17 features...")

X = pd.DataFrame(
    [extract_features(url) for url in df["url"]]
)

y = df["phishing"]
groups = df["registered_domain"]


# ==================================================
# RECREATE ORIGINAL SPLIT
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
# RECREATE FOLD 1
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

train_idx, val_idx = fold_splits[0]

X_train = X_train_val.iloc[train_idx]
X_val = X_train_val.iloc[val_idx]

y_train = y_train_val.iloc[train_idx]
y_val = y_train_val.iloc[val_idx]

df_val = df_train_val.iloc[
    val_idx
].copy()


# ==================================================
# TRAIN FOLD 1 MODEL
# ==================================================

print("\nTraining Fold 1 Random Forest...")

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=2
)

model.fit(X_train, y_train)

predictions = model.predict(X_val)

df_val["actual"] = y_val.to_numpy()
df_val["predicted"] = predictions

df_val["phishing_probability"] = (
    model.predict_proba(X_val)[:, 1]
)


# ==================================================
# IDENTIFY GOOGLE-RELATED DOMAINS
# ==================================================

google_domains = [
    "google.com",
    "googleusercontent.com",
    "translate.goog",
    "blogspot.com",
    "appspot.com",
    "googleapis.com",
    "gstatic.com",
    "googlesyndication.com"
]

def is_google_related(domain):

    return any(
        domain == item or domain.endswith("." + item)
        for item in google_domains
    )


df_val["google_related"] = (
    df_val["registered_domain"].apply(
        is_google_related
    )
)

google_df = df_val[
    df_val["google_related"]
].copy()


# ==================================================
# GOOGLE DOMAIN OVERVIEW
# ==================================================

print("\n" + "=" * 75)
print("GOOGLE-RELATED DOMAIN OVERVIEW")
print("=" * 75)

print("Total Fold 1 records:", len(df_val))
print("Google-related records:", len(google_df))

if len(google_df) > 0:

    print("\nLabel distribution:")

    print(
        google_df["actual"]
        .value_counts()
        .rename(index={
            0: "Legitimate",
            1: "Phishing"
        })
        .to_string()
    )

    print("\nPrediction distribution:")

    print(
        google_df["predicted"]
        .value_counts()
        .rename(index={
            0: "Predicted legitimate",
            1: "Predicted phishing"
        })
        .to_string()
    )


# ==================================================
# GOOGLE DOMAIN PERFORMANCE
# ==================================================

print("\n" + "=" * 75)
print("GOOGLE-RELATED DOMAIN CLASSIFICATION")
print("=" * 75)

if len(google_df) > 0:

    google_tp = len(
        google_df[
            (google_df["actual"] == 1) &
            (google_df["predicted"] == 1)
        ]
    )

    google_fn = len(
        google_df[
            (google_df["actual"] == 1) &
            (google_df["predicted"] == 0)
        ]
    )

    google_tn = len(
        google_df[
            (google_df["actual"] == 0) &
            (google_df["predicted"] == 0)
        ]
    )

    google_fp = len(
        google_df[
            (google_df["actual"] == 0) &
            (google_df["predicted"] == 1)
        ]
    )

    print("True positives:", google_tp)
    print("False negatives:", google_fn)
    print("True negatives:", google_tn)
    print("False positives:", google_fp)

    phishing_total = google_tp + google_fn

    if phishing_total > 0:

        recall = google_tp / phishing_total * 100

        print(
            f"Google-related phishing recall: "
            f"{recall:.2f}%"
        )


# ==================================================
# REGISTERED DOMAIN BREAKDOWN
# ==================================================

print("\n" + "=" * 75)
print("GOOGLE-RELATED REGISTERED DOMAIN BREAKDOWN")
print("=" * 75)

if len(google_df) > 0:

    domain_summary = google_df.groupby(
        "registered_domain"
    ).agg(
        total_urls=("url", "count"),
        legitimate=("actual", lambda x: (x == 0).sum()),
        phishing=("actual", lambda x: (x == 1).sum()),
        detected_phishing=(
            "predicted",
            lambda x: 0
        )
    )

    detected_counts = google_df[
        (google_df["actual"] == 1) &
        (google_df["predicted"] == 1)
    ].groupby("registered_domain").size()

    missed_counts = google_df[
        (google_df["actual"] == 1) &
        (google_df["predicted"] == 0)
    ].groupby("registered_domain").size()

    domain_summary["detected_phishing"] = (
        detected_counts
    ).fillna(0).astype(int)

    domain_summary["missed_phishing"] = (
        missed_counts
    ).fillna(0).astype(int)

    print(
        domain_summary.sort_values(
            "total_urls",
            ascending=False
        ).to_string()
    )


# ==================================================
# GOOGLE-RELATED MISSED PHISHING URL PATTERNS
# ==================================================

print("\n" + "=" * 75)
print("GOOGLE-RELATED FALSE NEGATIVE URL PATTERNS")
print("=" * 75)

google_fn = google_df[
    (google_df["actual"] == 1) &
    (google_df["predicted"] == 0)
].copy()

if len(google_fn) > 0:

    google_fn["hostname"] = google_fn["url"].apply(
        lambda url: urlparse(
            url if "://" in url else "http://" + url
        ).hostname or ""
    )

    print("\nMost common hostnames:")

    print(
        google_fn["hostname"]
        .value_counts()
        .head(15)
        .to_string()
    )

    print("\nMost common URL path prefixes:")

    google_fn["path"] = google_fn["url"].apply(
        lambda url: urlparse(
            url if "://" in url else "http://" + url
        ).path
    )

    print(
        google_fn["path"]
        .value_counts()
        .head(15)
        .to_string()
    )

    print("\nSample Google-related missed phishing URLs:")

    print(
        google_fn[
            [
                "url",
                "registered_domain",
                "phishing_probability"
            ]
        ].head(25).to_string(index=False)
    )

else:

    print("No Google-related false negatives found.")


# ==================================================
# NON-GOOGLE FALSE NEGATIVES
# ==================================================

print("\n" + "=" * 75)
print("NON-GOOGLE FALSE NEGATIVE COUNT")
print("=" * 75)

non_google_fn = df_val[
    (df_val["actual"] == 1) &
    (df_val["predicted"] == 0) &
    (~df_val["google_related"])
]

print(
    "Non-Google false negatives:",
    len(non_google_fn)
)


# ==================================================
# FINAL SUMMARY
# ==================================================

print("\n" + "=" * 75)
print("GOOGLE DOMAIN ANALYSIS COMPLETED")
print("=" * 75)

print("Google-related false negatives:", len(google_fn))
print("Non-Google false negatives:", len(non_google_fn))

print("\nProduction phishing model was NOT changed.")
print("Reserved final test set was NOT used.")
