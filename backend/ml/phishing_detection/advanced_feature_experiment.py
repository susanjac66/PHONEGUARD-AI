
import re
import pandas as pd
import numpy as np

from urllib.parse import urlparse
from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)
import tldextract

from ml.phishing_detection.feature_extractor import extract_features


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

DATASET_PATH = "ml/phishing_detection/dataset/PhishFusion.csv"

extract_domain = tldextract.TLDExtract(suffix_list_urls=())

BRANDS = [
    "google", "microsoft", "apple", "amazon",
    "facebook", "instagram", "paypal", "netflix",
    "whatsapp", "linkedin"
]

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "update",
    "secure", "signin", "banking", "password",
    "confirm", "wallet"
]

RISKY_EXTENSIONS = [
    ".exe", ".apk", ".msi", ".bat",
    ".scr", ".zip", ".rar"
]


# --------------------------------------------------
# EXTRA FEATURE EXTRACTION
# --------------------------------------------------

def extract_advanced_features(url):

    url = str(url).strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)

    hostname = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()

    domain_info = extract_domain(hostname)

    subdomain = domain_info.subdomain.lower()
    domain = domain_info.domain.lower()

    subdomain_labels = subdomain.split(".") if subdomain else []

    features = {
        "brand_in_subdomain": int(
            any(
                brand in label
                for label in subdomain_labels
                for brand in BRANDS
            )
        ),

        "hostname_suspicious_word_count": sum(
            word in hostname for word in SUSPICIOUS_WORDS
        ),

        "path_suspicious_word_count": sum(
            word in path for word in SUSPICIOUS_WORDS
        ),

        "path_segment_count": len([
            segment for segment in path.split("/")
            if segment
        ]),

        "risky_file_extension": int(
            any(path.endswith(ext) for ext in RISKY_EXTENSIONS)
        )
    }

    return features


# --------------------------------------------------
# REGISTERED DOMAIN GROUPING
# --------------------------------------------------

def get_registered_domain(url):

    url = str(url).strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    hostname = urlparse(url).hostname or ""

    if not hostname:
        return ""

    domain_info = extract_domain(hostname)

    return domain_info.top_domain_under_public_suffix or hostname


# --------------------------------------------------
# LOAD DATASET
# --------------------------------------------------

print("Loading phishing dataset...")

df = pd.read_csv(DATASET_PATH)

df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

df = df.dropna(subset=["url", "phishing"]).reset_index(drop=True)

df["phishing"] = df["phishing"].astype(int)

print("Dataset records:", len(df))


# --------------------------------------------------
# ORIGINAL 17 FEATURES
# --------------------------------------------------

print("\nExtracting original features...")

original_features = pd.DataFrame(
    [extract_features(url) for url in df["url"]]
)

X_original = original_features
y = df["phishing"]


# --------------------------------------------------
# ADVANCED FEATURES
# --------------------------------------------------

print("Extracting advanced features...")

advanced_features = pd.DataFrame(
    [extract_advanced_features(url) for url in df["url"]]
)

X_enhanced = pd.concat(
    [X_original, advanced_features],
    axis=1
)

print("Original feature count:", X_original.shape[1])
print("Enhanced feature count:", X_enhanced.shape[1])


# --------------------------------------------------
# REGISTERED DOMAIN GROUPS
# --------------------------------------------------

print("\nPreparing registered-domain split...")

groups = df["url"].apply(get_registered_domain)

valid_mask = groups != ""

X_original = X_original.loc[valid_mask].reset_index(drop=True)
X_enhanced = X_enhanced.loc[valid_mask].reset_index(drop=True)
y = y.loc[valid_mask].reset_index(drop=True)
groups = groups.loc[valid_mask].reset_index(drop=True)


# First split: 80% development data, 20% final test
split_one = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_val_idx, test_idx = next(
    split_one.split(X_original, y, groups)
)

# Second split: separate training and validation data
split_two = GroupShuffleSplit(
    n_splits=1,
    test_size=0.25,
    random_state=43
)

train_relative, val_relative = next(
    split_two.split(
        X_original.iloc[train_val_idx],
        y.iloc[train_val_idx],
        groups.iloc[train_val_idx]
    )
)

train_idx = train_val_idx[train_relative]
val_idx = train_val_idx[val_relative]

print("Training records:", len(train_idx))
print("Validation records:", len(val_idx))
print("Final test records:", len(test_idx))


# --------------------------------------------------
# TRAIN AND EVALUATE
# --------------------------------------------------

def train_and_evaluate(name, X):

    print("\n" + "=" * 65)
    print(name)
    print("=" * 65)

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=2
    )

    model.fit(
        X.iloc[train_idx],
        y.iloc[train_idx]
    )

    predictions = model.predict(X.iloc[test_idx])

    accuracy = accuracy_score(y.iloc[test_idx], predictions)
    precision = precision_score(y.iloc[test_idx], predictions, zero_division=0)
    recall = recall_score(y.iloc[test_idx], predictions, zero_division=0)
    f1 = f1_score(y.iloc[test_idx], predictions, zero_division=0)

    tn, fp, fn, tp = confusion_matrix(
        y.iloc[test_idx],
        predictions,
        labels=[0, 1]
    ).ravel()

    false_negative_rate = (
        fn / (fn + tp) * 100
        if (fn + tp) else 0
    )

    print("Accuracy:", round(accuracy * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall:", round(recall * 100, 2), "%")
    print("F1 Score:", round(f1 * 100, 2), "%")
    print("False Negative Rate:", round(false_negative_rate, 2), "%")

    print("\nConfusion Matrix:")
    print(confusion_matrix(y.iloc[test_idx], predictions, labels=[0, 1]))

    return model


# --------------------------------------------------
# COMPARISON
# --------------------------------------------------

print("\nStarting model comparison...")

original_model = train_and_evaluate(
    "ORIGINAL MODEL - 17 FEATURES",
    X_original
)

enhanced_model = train_and_evaluate(
    "ENHANCED MODEL - 17 + 5 FEATURES",
    X_enhanced
)

print("\nENHANCED MODEL FEATURE IMPORTANCE")
print("=" * 65)

importance = pd.DataFrame({
    "Feature": X_enhanced.columns,
    "Importance": enhanced_model.feature_importances_
})

importance = importance.sort_values(
    by="Importance",
    ascending=False
)

print(importance.to_string(index=False))

print("\n" + "=" * 65)
print("EXPERIMENT COMPLETED")
print("Production model was NOT changed.")
print("=" * 65)
