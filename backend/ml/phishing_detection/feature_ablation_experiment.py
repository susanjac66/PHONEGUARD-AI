
import re
import pandas as pd
import tldextract

from urllib.parse import urlparse

from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)

from ml.phishing_detection.feature_extractor import extract_features


# ==================================================
# CONFIGURATION
# ==================================================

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


# ==================================================
# ADVANCED FEATURE EXTRACTION
# ==================================================

def extract_advanced_features(url):

    url = str(url).strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)

    hostname = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()

    domain_info = extract_domain(hostname)
    subdomain = domain_info.subdomain.lower()

    subdomain_labels = subdomain.split(".") if subdomain else []

    return {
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

    domain_info = extract_domain(hostname)

    return domain_info.top_domain_under_public_suffix or hostname


# ==================================================
# LOAD DATASET
# ==================================================

print("Loading phishing dataset...")

df = pd.read_csv(DATASET_PATH)

df = df.drop_duplicates(subset=["url"])
df = df.dropna(subset=["url", "phishing"])
df = df.reset_index(drop=True)

df["phishing"] = df["phishing"].astype(int)

print("Dataset records:", len(df))


# ==================================================
# EXTRACT ORIGINAL FEATURES
# ==================================================

print("\nExtracting original 17 features...")

X_original = pd.DataFrame(
    [extract_features(url) for url in df["url"]]
)

y = df["phishing"]


# ==================================================
# EXTRACT FIVE ADVANCED FEATURES
# ==================================================

print("Extracting five advanced features...")

X_advanced = pd.DataFrame(
    [extract_advanced_features(url) for url in df["url"]]
)

print("Original feature count:", X_original.shape[1])
print("Advanced feature count:", X_advanced.shape[1])


# ==================================================
# REGISTERED DOMAIN GROUPING
# ==================================================

print("\nPreparing registered-domain groups...")

groups = df["url"].apply(get_registered_domain)

valid_mask = groups != ""

X_original = X_original.loc[valid_mask].reset_index(drop=True)
X_advanced = X_advanced.loc[valid_mask].reset_index(drop=True)
y = y.loc[valid_mask].reset_index(drop=True)
groups = groups.loc[valid_mask].reset_index(drop=True)


# ==================================================
# TRAIN / VALIDATION / TEST SPLIT
# ==================================================

print("\nCreating training, validation and test splits...")

split_one = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_val_idx, test_idx = next(
    split_one.split(X_original, y, groups)
)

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
print("Reserved test records:", len(test_idx))


# ==================================================
# FEATURE COMBINATIONS
# ==================================================

feature_sets = {

    "Original 17 features": [],

    "Original + path segment count": [
        "path_segment_count"
    ],

    "Original + suspicious path words": [
        "path_suspicious_word_count"
    ],

    "Original + risky file extension": [
        "risky_file_extension"
    ],

    "Original + all five advanced features": [
        "brand_in_subdomain",
        "hostname_suspicious_word_count",
        "path_suspicious_word_count",
        "path_segment_count",
        "risky_file_extension"
    ]
}


# ==================================================
# RUN FEATURE ABLATION EXPERIMENTS
# ==================================================

results = []

print("\nStarting feature ablation experiments...")

for experiment_name, selected_features in feature_sets.items():

    print("\n" + "=" * 65)
    print(experiment_name)
    print("=" * 65)

    if selected_features:

        X = pd.concat(
            [
                X_original,
                X_advanced[selected_features]
            ],
            axis=1
        )

    else:

        X = X_original.copy()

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

    predictions = model.predict(X.iloc[val_idx])

    accuracy = accuracy_score(
        y.iloc[val_idx], predictions
    )

    precision = precision_score(
        y.iloc[val_idx],
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y.iloc[val_idx],
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y.iloc[val_idx],
        predictions,
        zero_division=0
    )

    results.append({
        "Experiment": experiment_name,
        "Feature Count": X.shape[1],
        "Accuracy (%)": round(accuracy * 100, 2),
        "Precision (%)": round(precision * 100, 2),
        "Recall (%)": round(recall * 100, 2),
        "F1 Score (%)": round(f1 * 100, 2)
    })

    print("Accuracy:", round(accuracy * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall:", round(recall * 100, 2), "%")
    print("F1 Score:", round(f1 * 100, 2), "%")


# ==================================================
# FINAL COMPARISON
# ==================================================

print("\n" + "=" * 80)
print("FEATURE ABLATION COMPARISON")
print("=" * 80)

results_df = pd.DataFrame(results)

print(results_df.to_string(index=False))

print("\nFEATURE ABLATION EXPERIMENT COMPLETED.")
print("Final test dataset was not used for feature selection.")
print("Production model was NOT changed.")
