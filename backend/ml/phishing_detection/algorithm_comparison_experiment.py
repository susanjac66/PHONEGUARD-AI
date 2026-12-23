
import time
import pandas as pd

from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.impute import SimpleImputer

from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import (
    RandomForestClassifier,
    ExtraTreesClassifier,
    GradientBoostingClassifier
)

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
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
# EXTRACT ORIGINAL 17 FEATURES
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

import re
from urllib.parse import urlparse
import tldextract

domain_extractor = tldextract.TLDExtract(suffix_list_urls=())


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
# DEFINE ALGORITHMS
# ==================================================

algorithms = {

    "Logistic Regression": make_pipeline(
        SimpleImputer(strategy="median"),
        StandardScaler(),
        LogisticRegression(
            max_iter=1000,
            random_state=42
        )
    ),

    "Decision Tree": make_pipeline(
        SimpleImputer(strategy="median"),
        DecisionTreeClassifier(
            max_depth=20,
            min_samples_leaf=2,
            random_state=42
        )
    ),

    "Random Forest": make_pipeline(
        SimpleImputer(strategy="median"),
        RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=2
        )
    ),

    "Extra Trees": make_pipeline(
        SimpleImputer(strategy="median"),
        ExtraTreesClassifier(
            n_estimators=100,
            max_depth=20,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=2
        )
    ),

    "Gradient Boosting": make_pipeline(
        SimpleImputer(strategy="median"),
        GradientBoostingClassifier(
            n_estimators=100,
            learning_rate=0.1,
            max_depth=3,
            random_state=42
        )
    )
}


# ==================================================
# TRAIN AND EVALUATE
# ==================================================

results = []

print("\nStarting algorithm comparison...")

for name, model in algorithms.items():

    print("\n" + "=" * 65)
    print("Algorithm:", name)
    print("=" * 65)

    start_time = time.perf_counter()

    model.fit(X_train, y_train)

    training_time = time.perf_counter() - start_time

    prediction_start = time.perf_counter()

    predictions = model.predict(X_val)

    prediction_time = time.perf_counter() - prediction_start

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

    tn, fp, fn, tp = confusion_matrix(
        y_val, predictions, labels=[0, 1]
    ).ravel()

    false_positive_rate = (
        fp / (fp + tn) * 100
        if (fp + tn) else 0
    )

    false_negative_rate = (
        fn / (fn + tp) * 100
        if (fn + tp) else 0
    )

    results.append({
        "Algorithm": name,
        "Accuracy (%)": round(accuracy * 100, 2),
        "Precision (%)": round(precision * 100, 2),
        "Recall (%)": round(recall * 100, 2),
        "F1 Score (%)": round(f1 * 100, 2),
        "False Positive Rate (%)": round(false_positive_rate, 2),
        "False Negative Rate (%)": round(false_negative_rate, 2),
        "Training Time (s)": round(training_time, 2),
        "Prediction Time (s)": round(prediction_time, 4)
    })

    print("Accuracy:", round(accuracy * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall:", round(recall * 100, 2), "%")
    print("F1 Score:", round(f1 * 100, 2), "%")
    print("False Positive Rate:", round(false_positive_rate, 2), "%")
    print("False Negative Rate:", round(false_negative_rate, 2), "%")
    print("Training Time:", round(training_time, 2), "seconds")
    print("Prediction Time:", round(prediction_time, 4), "seconds")

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_val, predictions, labels=[0, 1]))


# ==================================================
# FINAL COMPARISON TABLE
# ==================================================

print("\n" + "=" * 100)
print("FINAL ALGORITHM COMPARISON")
print("=" * 100)

results_df = pd.DataFrame(results)

print(
    results_df.sort_values(
        by="F1 Score (%)",
        ascending=False
    ).to_string(index=False)
)

print("\nALGORITHM COMPARISON COMPLETED.")
print("Reserved test dataset was not used.")
print("Production phishing model was NOT changed.")
