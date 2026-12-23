
import re
import time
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
# EXTRACT FEATURES
# ==================================================

print("\nExtracting original 17 features...")

X = pd.DataFrame(
    [extract_features(url) for url in df["url"]]
)

y = df["phishing"]


# ==================================================
# REGISTERED DOMAIN GROUPING
# ==================================================

print("\nPreparing registered-domain groups...")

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


groups = df["url"].apply(get_registered_domain)

valid_mask = groups != ""

X = X.loc[valid_mask].reset_index(drop=True)
y = y.loc[valid_mask].reset_index(drop=True)
groups = groups.loc[valid_mask].reset_index(drop=True)


# ==================================================
# TRAIN / VALIDATION / TEST SPLIT
# ==================================================

print("\nSplitting dataset by registered domain...")

split_one = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_val_idx, test_idx = next(
    split_one.split(X, y, groups)
)

split_two = GroupShuffleSplit(
    n_splits=1,
    test_size=0.25,
    random_state=43
)

train_relative, val_relative = next(
    split_two.split(
        X.iloc[train_val_idx],
        y.iloc[train_val_idx],
        groups.iloc[train_val_idx]
    )
)

train_idx = train_val_idx[train_relative]
val_idx = train_val_idx[val_relative]

X_train = X.iloc[train_idx]
X_val = X.iloc[val_idx]

y_train = y.iloc[train_idx]
y_val = y.iloc[val_idx]

print("Training records:", len(train_idx))
print("Validation records:", len(val_idx))
print("Reserved test records:", len(test_idx))


# ==================================================
# RANDOM FOREST CONFIGURATIONS
# ==================================================

configurations = [

    {
        "name": "Baseline",
        "n_estimators": 100,
        "max_depth": 20,
        "min_samples_leaf": 2
    },

    {
        "name": "More Trees (200)",
        "n_estimators": 200,
        "max_depth": 20,
        "min_samples_leaf": 2
    },

    {
        "name": "Shallower Trees",
        "n_estimators": 100,
        "max_depth": 15,
        "min_samples_leaf": 2
    },

    {
        "name": "Deeper Trees",
        "n_estimators": 100,
        "max_depth": 30,
        "min_samples_leaf": 2
    },

    {
        "name": "Larger Leaf Size",
        "n_estimators": 100,
        "max_depth": 20,
        "min_samples_leaf": 5
    },

    {
        "name": "Combined Configuration A",
        "n_estimators": 200,
        "max_depth": 15,
        "min_samples_leaf": 2
    },

    {
        "name": "Combined Configuration B",
        "n_estimators": 200,
        "max_depth": 20,
        "min_samples_leaf": 5
    }
]


# ==================================================
# RUN EXPERIMENTS
# ==================================================

results = []

print("\nStarting Random Forest tuning...")

for config in configurations:

    print("\n" + "=" * 65)
    print("Configuration:", config["name"])
    print("=" * 65)

    model = RandomForestClassifier(
        n_estimators=config["n_estimators"],
        max_depth=config["max_depth"],
        min_samples_leaf=config["min_samples_leaf"],
        random_state=42,
        n_jobs=2
    )

    start_time = time.perf_counter()

    model.fit(X_train, y_train)

    training_time = time.perf_counter() - start_time

    predictions = model.predict(X_val)

    accuracy = accuracy_score(y_val, predictions)

    precision = precision_score(
        y_val, predictions, zero_division=0
    )

    recall = recall_score(
        y_val, predictions, zero_division=0
    )

    f1 = f1_score(
        y_val, predictions, zero_division=0
    )

    results.append({
        "Configuration": config["name"],
        "Trees": config["n_estimators"],
        "Max Depth": config["max_depth"],
        "Min Samples Leaf": config["min_samples_leaf"],
        "Accuracy (%)": round(accuracy * 100, 2),
        "Precision (%)": round(precision * 100, 2),
        "Recall (%)": round(recall * 100, 2),
        "F1 Score (%)": round(f1 * 100, 2),
        "Training Time (s)": round(training_time, 2)
    })

    print("Accuracy:", round(accuracy * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall:", round(recall * 100, 2), "%")
    print("F1 Score:", round(f1 * 100, 2), "%")
    print("Training Time:", round(training_time, 2), "seconds")


# ==================================================
# FINAL COMPARISON
# ==================================================

print("\n" + "=" * 100)
print("RANDOM FOREST HYPERPARAMETER COMPARISON")
print("=" * 100)

results_df = pd.DataFrame(results)

print(
    results_df.sort_values(
        by="F1 Score (%)",
        ascending=False
    ).to_string(index=False)
)

print("\nHYPERPARAMETER EXPERIMENT COMPLETED.")
print("Reserved test dataset was not used.")
print("Production phishing model was NOT changed.")
