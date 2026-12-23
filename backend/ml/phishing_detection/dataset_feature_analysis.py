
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

# Extract original features
X = pd.DataFrame(
    df["url"].apply(extract_features).tolist()
)


# Registered-domain grouping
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


# Reproduce previous three-way split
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


# Train original Random Forest
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=2
)

model.fit(X.iloc[train_idx], y.iloc[train_idx])


# Predict final test data
probabilities = model.predict_proba(
    X.iloc[test_idx]
)[:, list(model.classes_).index(1)]

predictions = (probabilities >= 0.50).astype(int)


# Prepare analysis data
analysis = df.iloc[test_idx].copy()

analysis["predicted"] = predictions
analysis["phishing_probability"] = probabilities

# Extract URL features for comparison
analysis_features = X.iloc[test_idx].copy()

analysis = pd.concat(
    [analysis.reset_index(drop=True),
     analysis_features.reset_index(drop=True)],
    axis=1
)

# Identify groups
correct_phishing = analysis[
    (analysis["phishing"] == 1) &
    (analysis["predicted"] == 1)
]

missed_phishing = analysis[
    (analysis["phishing"] == 1) &
    (analysis["predicted"] == 0)
]

false_positives = analysis[
    (analysis["phishing"] == 0) &
    (analysis["predicted"] == 1)
]


# Feature comparison
feature_columns = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "digit_count",
    "subdomain_count",
    "https_used",
    "ip_address_used",
    "suspicious_word_count"
]

print("\nPHISHING FEATURE COMPARISON")
print("=" * 75)

comparison = pd.DataFrame({
    "Detected phishing": correct_phishing[feature_columns].mean(),
    "Missed phishing": missed_phishing[feature_columns].mean()
})

print(comparison.round(2).to_string())


# HTTPS distribution
print("\nHTTPS DISTRIBUTION")
print("=" * 75)

for name, group in [
    ("Detected phishing", correct_phishing),
    ("Missed phishing", missed_phishing)
]:
    https_percentage = group["https_used"].mean() * 100

    print(f"{name}: {https_percentage:.2f}% HTTPS")


# Common registered domains among missed URLs
print("\nMOST COMMON REGISTERED DOMAINS AMONG MISSED URLS")
print("=" * 75)

missed_domains = missed_phishing["url"].apply(
    get_registered_domain
)

print(missed_domains.value_counts().head(15).to_string())


# Hosting/platform patterns
print("\nCOMMON HOSTING PLATFORMS AMONG MISSED URLS")
print("=" * 75)

missed_hostnames = missed_phishing["url"].apply(
    lambda url: (urlparse(
        url if "://" in url else "http://" + url
    ).hostname or "").lower()
)

platforms = [
    "github.com",
    "codeload.github.com",
    "wix.com",
    "wixsite.com",
    "google.com",
    "wordpress.com",
    "blogspot.com",
    "cloudflare.com"
]

for platform in platforms:
    count = missed_hostnames.apply(
        lambda host: host == platform or host.endswith("." + platform)
    ).sum()

    print(f"{platform}: {count}")


print("\nANALYSIS SUMMARY")
print("=" * 75)
print(f"Correctly detected phishing: {len(correct_phishing)}")
print(f"Missed phishing: {len(missed_phishing)}")
print(f"False positives: {len(false_positives)}")

print("\nDATASET FEATURE ANALYSIS COMPLETED.")
print("Production model was not changed.")
