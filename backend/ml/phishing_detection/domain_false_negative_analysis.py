
import pandas as pd
from urllib.parse import urlparse

from ml.phishing_detection.feature_extractor import extract_features
from ml.phishing_detection.hostname_features import extract_domain

from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier


# 1. Load dataset
df = pd.read_csv("ml/phishing_detection/dataset/PhishFusion.csv")
df = df.drop_duplicates(subset="url", keep="first").copy()

y = df["phishing"].astype(int)

# 2. Extract original 17 features
X = pd.DataFrame(
    df["url"].apply(extract_features).tolist()
)


# 3. Identify registered domains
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


# 4. Reproduce the registered-domain test split
splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_idx, test_idx = next(
    splitter.split(X, y, groups=groups)
)


# 5. Train the original model configuration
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


# 6. Predict test URLs
predictions = model.predict(X.iloc[test_idx])
probabilities = model.predict_proba(X.iloc[test_idx])

phishing_index = list(model.classes_).index(1)

phishing_probabilities = probabilities[:, phishing_index]


# 7. Create results table
results = pd.DataFrame({
    "url": df["url"].iloc[test_idx].values,
    "registered_domain": groups.iloc[test_idx].values,
    "actual": y.iloc[test_idx].values,
    "predicted": predictions,
    "phishing_probability": phishing_probabilities
})


# 8. Select false negatives
false_negatives = results[
    (results["actual"] == 1) &
    (results["predicted"] == 0)
].copy()


# 9. Analyse errors by registered domain
domain_summary = results.groupby(
    "registered_domain"
).agg(
    total_test_urls=("url", "count"),
    actual_phishing=("actual", "sum")
)

false_negative_counts = false_negatives.groupby(
    "registered_domain"
).size()

domain_summary["false_negatives"] = (
    false_negative_counts.reindex(
        domain_summary.index,
        fill_value=0
    )
)

domain_summary["false_negative_rate"] = (
    domain_summary["false_negatives"] /
    domain_summary["actual_phishing"].replace(0, pd.NA)
) * 100

domain_summary["average_phishing_probability"] = (
    results.groupby("registered_domain")[
        "phishing_probability"
    ].mean() * 100
)

# Only domains with at least one false negative
domain_summary = domain_summary[
    domain_summary["false_negatives"] > 0
].sort_values(
    ["false_negatives", "actual_phishing"],
    ascending=False
)


# 10. Display results
print("\nDOMAIN-LEVEL FALSE-NEGATIVE ANALYSIS")
print("=" * 65)

print("Total test URLs:", len(results))
print("Total false negatives:", len(false_negatives))
print("Domains with false negatives:", len(domain_summary))

print("\nTOP 20 DOMAINS CONTRIBUTING TO FALSE NEGATIVES")
print("=" * 65)

if domain_summary.empty:
    print("No false-negative domains found.")
else:
    print(
        domain_summary.head(20).round(2).to_string()
    )

print("\nANALYSIS COMPLETED.")
print("Production model was not changed.")
