
import re
import time
import numpy as np
import pandas as pd
import tldextract

from urllib.parse import urlparse

from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold
)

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
# RESERVE FINAL TEST SET
# ==================================================

print("\nReserving final test set...")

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

print("Cross-validation records:", len(X_train_val))
print("Reserved test records:", len(test_idx))


# ==================================================
# 5-FOLD STRATIFIED GROUP CROSS-VALIDATION
# ==================================================

print("\nStarting 5-fold Stratified Group Cross-Validation...")

cross_validator = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

fold_results = []

total_start = time.perf_counter()

for fold_number, (train_idx, val_idx) in enumerate(
    cross_validator.split(
        X_train_val,
        y_train_val,
        groups_train_val
    ),
    start=1
):

    print("\n" + "=" * 65)
    print("FOLD", fold_number)
    print("=" * 65)

    X_train = X_train_val.iloc[train_idx]
    X_val = X_train_val.iloc[val_idx]

    y_train = y_train_val.iloc[train_idx]
    y_val = y_train_val.iloc[val_idx]

    print("Training records:", len(train_idx))
    print("Validation records:", len(val_idx))

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=2
    )

    start_time = time.perf_counter()

    model.fit(X_train, y_train)

    training_time = time.perf_counter() - start_time

    predictions = model.predict(X_val)

    accuracy = accuracy_score(y_val, predictions)

    precision = precision_score(
        y_val,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_val,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_val,
        predictions,
        zero_division=0
    )

    fold_results.append({
        "Fold": fold_number,
        "Accuracy (%)": accuracy * 100,
        "Precision (%)": precision * 100,
        "Recall (%)": recall * 100,
        "F1 Score (%)": f1 * 100,
        "Training Time (s)": training_time
    })

    print("Accuracy:", round(accuracy * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall:", round(recall * 100, 2), "%")
    print("F1 Score:", round(f1 * 100, 2), "%")
    print("Training Time:", round(training_time, 2), "seconds")


# ==================================================
# CROSS-VALIDATION SUMMARY
# ==================================================

results_df = pd.DataFrame(fold_results)

print("\n" + "=" * 80)
print("5-FOLD CROSS-VALIDATION RESULTS")
print("=" * 80)

display_df = results_df.copy()

for column in display_df.columns:
    if column != "Fold":
        display_df[column] = display_df[column].round(2)

print(display_df.to_string(index=False))


# ==================================================
# MEAN AND STANDARD DEVIATION
# ==================================================

metric_columns = [
    "Accuracy (%)",
    "Precision (%)",
    "Recall (%)",
    "F1 Score (%)"
]

print("\n" + "=" * 80)
print("AVERAGE PERFORMANCE AND STANDARD DEVIATION")
print("=" * 80)

for metric in metric_columns:

    mean_value = results_df[metric].mean()
    std_value = results_df[metric].std()

    print(
        f"{metric}: "
        f"{mean_value:.2f}% "
        f"+/- {std_value:.2f}%"
    )


# ==================================================
# TOTAL TRAINING TIME
# ==================================================

total_time = time.perf_counter() - total_start

print("\nTotal experiment time:", round(total_time, 2), "seconds")

print("\nCROSS-VALIDATION EXPERIMENT COMPLETED.")
print("The reserved final test set was not used.")
print("Production phishing model was NOT changed.")
