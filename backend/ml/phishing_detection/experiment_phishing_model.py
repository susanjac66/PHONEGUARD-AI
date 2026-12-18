
import pandas as pd
import ipaddress
import joblib

from urllib.parse import urlparse
from ml.phishing_detection.feature_extractor import extract_features

from sklearn.model_selection import train_test_split, GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    brier_score_loss
)


DATASET_PATH = "ml/phishing_detection/dataset/PhishFusion.csv"

df = pd.read_csv(DATASET_PATH)

# Remove duplicate URLs
df = df.drop_duplicates(subset="url", keep="first").copy()

# Extract the same 17 features used by the existing model
features = df["url"].apply(extract_features)
X = pd.DataFrame(features.tolist())
y = df["phishing"].astype(int)

# Extract hostnames for domain-aware testing
def get_hostname(url):
    url = str(url).strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return urlparse(url).hostname or ""

groups = df["url"].apply(get_hostname)


def evaluate_model(name, X_train, X_test, y_train, y_test):
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=2
    )

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)

    phishing_index = list(model.classes_).index(1)
    phishing_probabilities = probabilities[:, phishing_index]

    print(f"\n{name}")
    print("-" * 45)
    print(f"Accuracy:  {accuracy_score(y_test, predictions) * 100:.2f}%")
    print(f"Precision: {precision_score(y_test, predictions, zero_division=0) * 100:.2f}%")
    print(f"Recall:    {recall_score(y_test, predictions, zero_division=0) * 100:.2f}%")
    print(f"F1 Score:  {f1_score(y_test, predictions, zero_division=0) * 100:.2f}%")
    print(f"Brier Score: {brier_score_loss(y_test, phishing_probabilities):.4f}")

    return model


# -------------------------------------------------
# TEST 1: Normal random split
# -------------------------------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

evaluate_model(
    "RANDOM SPLIT - MODEL A (ALL 17 FEATURES)",
    X_train,
    X_test,
    y_train,
    y_test
)

evaluate_model(
    "RANDOM SPLIT - MODEL B (WITHOUT HTTPS)",
    X_train.drop(columns=["https_used"]),
    X_test.drop(columns=["https_used"]),
    y_train,
    y_test
)


# -------------------------------------------------
# TEST 2: Hostname-based split
# -------------------------------------------------

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_indices, test_indices = next(
    splitter.split(X, y, groups=groups)
)

X_group_train = X.iloc[train_indices]
X_group_test = X.iloc[test_indices]
y_group_train = y.iloc[train_indices]
y_group_test = y.iloc[test_indices]

print("\nHOSTNAME SPLIT CLASS DISTRIBUTION")
print("Training:")
print(y_group_train.value_counts().to_string())
print("Testing:")
print(y_group_test.value_counts().to_string())

if y_group_train.nunique() < 2 or y_group_test.nunique() < 2:
    raise ValueError(
        "Hostname split does not contain both classes. "
        "We need to adjust the evaluation split."
    )

evaluate_model(
    "HOSTNAME SPLIT - MODEL A (ALL 17 FEATURES)",
    X_group_train,
    X_group_test,
    y_group_train,
    y_group_test
)

evaluate_model(
    "HOSTNAME SPLIT - MODEL B (WITHOUT HTTPS)",
    X_group_train.drop(columns=["https_used"]),
    X_group_test.drop(columns=["https_used"]),
    y_group_train,
    y_group_test
)

print("\nEXPERIMENT COMPLETED.")
print("No production model was changed.")
