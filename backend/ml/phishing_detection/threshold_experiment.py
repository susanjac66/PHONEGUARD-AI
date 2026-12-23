
import pandas as pd

from urllib.parse import urlparse

from ml.phishing_detection.feature_extractor import extract_features
from ml.phishing_detection.hostname_features import extract_domain

from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)


# Load dataset
df = pd.read_csv("ml/phishing_detection/dataset/PhishFusion.csv")
df = df.drop_duplicates(subset="url", keep="first").copy()

y = df["phishing"].astype(int)

# Extract the original 17 features only
X = pd.DataFrame(
    df["url"].apply(extract_features).tolist()
)


# Identify registered domains
def get_registered_domain(url):
    url = str(url).strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    hostname = urlparse(url).hostname or ""

    if not hostname:
        return ""

    domain_info = extract_domain(hostname)

    return domain_info.top_domain_under_public_suffix or hostname


groups = df["url"].apply(get_registered_domain)


# Split 1: Keep 20% of domains completely separate for final testing
first_split = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_val_idx, test_idx = next(
    first_split.split(X, y, groups=groups)
)


# Split 2: Divide remaining data into training and validation
second_split = GroupShuffleSplit(
    n_splits=1,
    test_size=0.25,
    random_state=43
)

train_local_idx, val_local_idx = next(
    second_split.split(
        X.iloc[train_val_idx],
        y.iloc[train_val_idx],
        groups=groups.iloc[train_val_idx]
    )
)

train_idx = train_val_idx[train_local_idx]
val_idx = train_val_idx[val_local_idx]


y_train = y.iloc[train_idx]
y_val = y.iloc[val_idx]
y_test = y.iloc[test_idx]


# Check class distributions
for name, labels in [
    ("TRAINING", y_train),
    ("VALIDATION", y_val),
    ("FINAL TEST", y_test)
]:
    print(f"\n{name} CLASS DISTRIBUTION")
    print(labels.value_counts().sort_index().to_string())

    if labels.nunique() < 2:
        raise ValueError(f"{name} split must contain both classes.")


# Train Random Forest
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=2
)

model.fit(X.iloc[train_idx], y_train)


# Get phishing probabilities
phishing_index = list(model.classes_).index(1)

val_probabilities = model.predict_proba(
    X.iloc[val_idx]
)[:, phishing_index]

test_probabilities = model.predict_proba(
    X.iloc[test_idx]
)[:, phishing_index]


def calculate_metrics(actual, probabilities, threshold):
    predictions = (probabilities >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predictions,
        labels=[0, 1]
    ).ravel()

    false_positive_rate = (
        fp / (fp + tn) if (fp + tn) > 0 else 0
    )

    return {
        "accuracy": accuracy_score(actual, predictions),
        "precision": precision_score(
            actual, predictions, zero_division=0
        ),
        "recall": recall_score(
            actual, predictions, zero_division=0
        ),
        "f1": f1_score(
            actual, predictions, zero_division=0
        ),
        "false_positive_rate": false_positive_rate
    }


# Threshold experiments on validation data
thresholds = [
    0.30, 0.35, 0.40, 0.45, 0.50,
    0.55, 0.60, 0.65, 0.70
]

print("\nVALIDATION THRESHOLD COMPARISON")
print("-" * 85)

results = []

for threshold in thresholds:
    metrics = calculate_metrics(
        y_val,
        val_probabilities,
        threshold
    )

    results.append((threshold, metrics))

    print(
        f"Threshold: {threshold:.2f} | "
        f"Accuracy: {metrics['accuracy'] * 100:.2f}% | "
        f"Precision: {metrics['precision'] * 100:.2f}% | "
        f"Recall: {metrics['recall'] * 100:.2f}% | "
        f"F1: {metrics['f1'] * 100:.2f}% | "
        f"False positives: {metrics['false_positive_rate'] * 100:.2f}%"
    )


# Select threshold with the best validation F1 score.
# If tied, prefer the threshold closest to 0.50.
best_threshold, best_metrics = max(
    results,
    key=lambda item: (
        item[1]["f1"],
        -abs(item[0] - 0.50)
    )
)

print("\nSELECTED THRESHOLD")
print(f"Threshold: {best_threshold:.2f}")
print("Selected using validation F1 score only.")


# Evaluate the untouched final test set
print("\nFINAL UNSEEN-DOMAIN TEST")
print("-" * 85)

for threshold in [0.50, best_threshold]:
    metrics = calculate_metrics(
        y_test,
        test_probabilities,
        threshold
    )

    print(f"\nThreshold: {threshold:.2f}")
    print(f"Accuracy: {metrics['accuracy'] * 100:.2f}%")
    print(f"Precision: {metrics['precision'] * 100:.2f}%")
    print(f"Recall: {metrics['recall'] * 100:.2f}%")
    print(f"F1 Score: {metrics['f1'] * 100:.2f}%")
    print(
        f"False Positive Rate: "
        f"{metrics['false_positive_rate'] * 100:.2f}%"
    )


print("\nTHRESHOLD EXPERIMENT COMPLETED.")
print("Production model was not changed.")
