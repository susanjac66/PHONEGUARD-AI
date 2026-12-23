
import re
import pandas as pd
import tldextract

from urllib.parse import urlparse

from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold
)

from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import confusion_matrix, classification_report

from ml.phishing_detection.feature_extractor import extract_features


# ==================================================
# CONFIGURATION
# ==================================================

DATASET_PATH = "ml/phishing_detection/dataset/PhishFusion.csv"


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
# REGISTERED DOMAIN EXTRACTION
# ==================================================

domain_extractor = tldextract.TLDExtract(
    suffix_list_urls=()
)


def get_registered_domain(url):

    url = str(url).strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    hostname = urlparse(url).hostname or ""

    if not hostname:
        return ""

    domain_info = domain_extractor(hostname)

    return domain_info.top_domain_under_public_suffix or hostname


print("\nExtracting registered domains...")

df["registered_domain"] = df["url"].apply(
    get_registered_domain
)

df = df[df["registered_domain"] != ""].reset_index(drop=True)


# ==================================================
# EXTRACT FEATURES
# ==================================================

print("\nExtracting original 17 features...")

X = pd.DataFrame(
    [extract_features(url) for url in df["url"]]
)

y = df["phishing"]
groups = df["registered_domain"]


# ==================================================
# RESERVE FINAL TEST SET
# ==================================================

print("\nRecreating the original dataset split...")

outer_split = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_val_idx, test_idx = next(
    outer_split.split(X, y, groups)
)

X_train_val = X.iloc[train_val_idx].reset_index(drop=True)
y_train_val = y.iloc[train_val_idx].reset_index(drop=True)
groups_train_val = groups.iloc[train_val_idx].reset_index(drop=True)

df_train_val = df.iloc[train_val_idx].reset_index(drop=True)


# ==================================================
# RECREATE FIVE FOLDS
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
# ANALYSE CLASS DISTRIBUTION
# ==================================================

print("\n" + "=" * 80)
print("CLASS DISTRIBUTION ACROSS FIVE FOLDS")
print("=" * 80)

fold_distribution = []

for fold_number, (train_idx, val_idx) in enumerate(
    fold_splits,
    start=1
):

    fold_labels = y_train_val.iloc[val_idx]

    legitimate = int((fold_labels == 0).sum())
    phishing = int((fold_labels == 1).sum())

    fold_distribution.append({
        "Fold": fold_number,
        "Total URLs": len(val_idx),
        "Legitimate": legitimate,
        "Phishing": phishing,
        "Phishing (%)": round(
            phishing / len(val_idx) * 100, 2
        )
    })

distribution_df = pd.DataFrame(fold_distribution)

print(distribution_df.to_string(index=False))


# ==================================================
# ANALYSE DOMAIN DISTRIBUTION
# ==================================================

print("\n" + "=" * 80)
print("REGISTERED DOMAIN DISTRIBUTION")
print("=" * 80)

for fold_number, (train_idx, val_idx) in enumerate(
    fold_splits,
    start=1
):

    fold_groups = groups_train_val.iloc[val_idx]

    print(
        f"Fold {fold_number}: "
        f"{fold_groups.nunique()} unique registered domains"
    )


# ==================================================
# TRAIN MODEL ON FOLDS 2-5 AND EVALUATE FOLD 1
# ==================================================

print("\n" + "=" * 80)
print("FOLD 1 DETAILED ERROR ANALYSIS")
print("=" * 80)

train_idx, val_idx = fold_splits[0]

X_train = X_train_val.iloc[train_idx]
X_val = X_train_val.iloc[val_idx]

y_train = y_train_val.iloc[train_idx]
y_val = y_train_val.iloc[val_idx]

df_val = df_train_val.iloc[val_idx].copy()

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=2
)

print("\nTraining Random Forest on Fold 1 training records...")

model.fit(X_train, y_train)

predictions = model.predict(X_val)

df_val["actual"] = y_val.to_numpy()
df_val["predicted"] = predictions

print("\nConfusion Matrix:")
print(
    confusion_matrix(
        y_val,
        predictions,
        labels=[0, 1]
    )
)

print("\nClassification Report:")
print(
    classification_report(
        y_val,
        predictions,
        target_names=["Legitimate", "Phishing"],
        zero_division=0
    )
)


# ==================================================
# FALSE NEGATIVES AND FALSE POSITIVES
# ==================================================

false_negatives = df_val[
    (df_val["actual"] == 1) &
    (df_val["predicted"] == 0)
].copy()

false_positives = df_val[
    (df_val["actual"] == 0) &
    (df_val["predicted"] == 1)
].copy()

print("\nFalse negatives:", len(false_negatives))
print("False positives:", len(false_positives))


# ==================================================
# COMMON DOMAINS AMONG FALSE NEGATIVES
# ==================================================

print("\n" + "=" * 80)
print("TOP REGISTERED DOMAINS AMONG FOLD 1 FALSE NEGATIVES")
print("=" * 80)

if len(false_negatives) > 0:

    print(
        false_negatives["registered_domain"]
        .value_counts()
        .head(20)
        .to_string()
    )

else:

    print("No false negatives found.")


# ==================================================
# COMMON DOMAINS AMONG FALSE POSITIVES
# ==================================================

print("\n" + "=" * 80)
print("TOP REGISTERED DOMAINS AMONG FOLD 1 FALSE POSITIVES")
print("=" * 80)

if len(false_positives) > 0:

    print(
        false_positives["registered_domain"]
        .value_counts()
        .head(20)
        .to_string()
    )

else:

    print("No false positives found.")


# ==================================================
# FEATURE COMPARISON
# ==================================================

print("\n" + "=" * 80)
print("FEATURE COMPARISON: DETECTED VS MISSED PHISHING")
print("=" * 80)

detected_phishing = df_val[
    (df_val["actual"] == 1) &
    (df_val["predicted"] == 1)
]

missed_phishing = df_val[
    (df_val["actual"] == 1) &
    (df_val["predicted"] == 0)
]

feature_columns = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "digit_count",
    "subdomain_count",
    "https_used",
    "ip_address_used",
    "suspicious_word_count"
]

comparison = pd.DataFrame({
    "Detected phishing": X_val.loc[
        detected_phishing.index.intersection(X_val.index),
        feature_columns
    ].mean(),

    "Missed phishing": X_val.loc[
        missed_phishing.index.intersection(X_val.index),
        feature_columns
    ].mean()
})

# Use the validation feature rows in their original order.
detected_positions = (
    (y_val.to_numpy() == 1) &
    (predictions == 1)
)

missed_positions = (
    (y_val.to_numpy() == 1) &
    (predictions == 0)
)

comparison = pd.DataFrame({
    "Detected phishing": X_val.iloc[
        detected_positions
    ][feature_columns].mean(),

    "Missed phishing": X_val.iloc[
        missed_positions
    ][feature_columns].mean()
})

print(comparison.round(2).to_string())


# ==================================================
# SHOW SAMPLE FALSE NEGATIVES
# ==================================================

print("\n" + "=" * 80)
print("SAMPLE MISSED PHISHING URLS")
print("=" * 80)

if len(false_negatives) > 0:

    print(
        false_negatives[
            ["url", "registered_domain"]
        ].head(20).to_string(index=False)
    )


# ==================================================
# FINAL SUMMARY
# ==================================================

print("\n" + "=" * 80)
print("FOLD 1 ANALYSIS COMPLETED")
print("=" * 80)

print("Fold 1 validation records:", len(val_idx))
print("Detected phishing:", len(detected_phishing))
print("Missed phishing:", len(false_negatives))
print("False positives:", len(false_positives))

print("\nReserved final test set was not used.")
print("Production phishing model was NOT changed.")
