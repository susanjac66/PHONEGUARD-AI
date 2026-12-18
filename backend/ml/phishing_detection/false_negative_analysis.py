
import pandas as pd

from urllib.parse import urlparse

from ml.phishing_detection.feature_extractor import extract_features
from ml.phishing_detection.hostname_features import extract_domain

from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier


# Load dataset
df = pd.read_csv("ml/phishing_detection/dataset/PhishFusion.csv")
df = df.drop_duplicates(subset="url", keep="first").copy()

y = df["phishing"].astype(int)

# Extract original 17 features
X = pd.DataFrame(
    df["url"].apply(extract_features).tolist()
)


# Group URLs by registered domain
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


# Reproduce the same registered-domain split
splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_idx, test_idx = next(
    splitter.split(X, y, groups=groups)
)

X_train = X.iloc[train_idx]
X_test = X.iloc[test_idx]

y_train = y.iloc[train_idx]
y_test = y.iloc[test_idx]


# Train the original model configuration
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=2
)

model.fit(X_train, y_train)


# Make predictions
predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)

phishing_index = list(model.classes_).index(1)
phishing_probabilities = probabilities[:, phishing_index]


# Identify false negatives
results = pd.DataFrame({
    "url": df["url"].iloc[test_idx].values,
    "actual": y_test.values,
    "predicted": predictions,
    "phishing_probability": phishing_probabilities
})

false_negatives = results[
    (results["actual"] == 1) &
    (results["predicted"] == 0)
].copy()

false_negatives = false_negatives.sort_values(
    "phishing_probability",
    ascending=True
)


# Display results
print("\nFALSE-NEGATIVE ANALYSIS")
print("=" * 60)

print(f"Total test URLs: {len(results)}")
print(f"Actual phishing URLs: {(results['actual'] == 1).sum()}")
print(f"False negatives: {len(false_negatives)}")

print(
    f"False-negative rate: "
    f"{len(false_negatives) / max((results['actual'] == 1).sum(), 1) * 100:.2f}%"
)

print("\n20 FALSE-NEGATIVE EXAMPLES")
print("=" * 60)

if false_negatives.empty:
    print("No false negatives found.")
else:
    for _, row in false_negatives.head(20).iterrows():
        print("\nURL:", row["url"])
        print(
            "Phishing probability:",
            f"{row['phishing_probability'] * 100:.2f}%"
        )

print("\nANALYSIS COMPLETED.")
print("Production model was not changed.")
