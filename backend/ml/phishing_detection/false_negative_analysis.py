
import pandas as pd

from urllib.parse import urlparse

from ml.phishing_detection.feature_extractor import extract_features
from ml.phishing_detection.hostname_features import extract_domain

from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix


# Load dataset
df = pd.read_csv("ml/phishing_detection/dataset/PhishFusion.csv")
df = df.drop_duplicates(subset="url", keep="first").copy()

y = df["phishing"].astype(int)

# Extract original 17 features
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


# Reproduce the exact three-way split
first_split = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_val_idx, test_idx = next(
    first_split.split(X, y, groups=groups)
)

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


# Train original model configuration
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=2
)

model.fit(X.iloc[train_idx], y.iloc[train_idx])


# Predict on the final unseen-domain test set
test_probabilities = model.predict_proba(
    X.iloc[test_idx]
)[:, list(model.classes_).index(1)]

threshold = 0.50

predictions = (test_probabilities >= threshold).astype(int)


# Prepare results
results = pd.DataFrame({
    "url": df["url"].iloc[test_idx].values,
    "actual": y.iloc[test_idx].values,
    "predicted": predictions,
    "phishing_probability": test_probabilities
})


# Identify false negatives
false_negatives = results[
    (results["actual"] == 1) &
    (results["predicted"] == 0)
].copy()

false_negatives = false_negatives.sort_values(
    "phishing_probability",
    ascending=True
)


# Identify false positives
false_positives = results[
    (results["actual"] == 0) &
    (results["predicted"] == 1)
].copy()


# Confusion matrix
tn, fp, fn, tp = confusion_matrix(
    results["actual"],
    results["predicted"],
    labels=[0, 1]
).ravel()


print("\nFINAL TEST CONFUSION MATRIX")
print("=" * 55)
print(f"True Negatives:  {tn}")
print(f"False Positives: {fp}")
print(f"False Negatives: {fn}")
print(f"True Positives:  {tp}")


print("\nFALSE-NEGATIVE ANALYSIS")
print("=" * 55)

print(f"Total test URLs: {len(results)}")
print(f"Actual phishing URLs: {(results['actual'] == 1).sum()}")
print(f"False negatives: {len(false_negatives)}")

print(
    f"False-negative rate: "
    f"{len(false_negatives) / max((results['actual'] == 1).sum(), 1) * 100:.2f}%"
)


print("\n20 MOST CONFIDENTLY MISSED PHISHING URLS")
print("=" * 55)

if false_negatives.empty:
    print("No false negatives found.")
else:
    for _, row in false_negatives.head(20).iterrows():
        print("\nURL:", row["url"])
        print(
            "Phishing probability:",
            f"{row['phishing_probability'] * 100:.2f}%"
        )


print("\nFALSE POSITIVE SUMMARY")
print("=" * 55)
print(f"Legitimate URLs incorrectly flagged: {len(false_positives)}")


print("\nANALYSIS COMPLETED.")
print("Production model was not changed.")
