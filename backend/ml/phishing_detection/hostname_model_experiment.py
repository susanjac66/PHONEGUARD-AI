
import pandas as pd

from ml.phishing_detection.feature_extractor import extract_features
from ml.phishing_detection.hostname_features import (
    extract_hostname_features,
    extract_domain
)

from sklearn.model_selection import train_test_split, GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    brier_score_loss
)


# Load original dataset and remove duplicate URLs
df = pd.read_csv("ml/phishing_detection/dataset/PhishFusion.csv")
df = df.drop_duplicates(subset="url", keep="first").copy()

y = df["phishing"].astype(int)

# Extract original 17 features
X_original = pd.DataFrame(
    df["url"].apply(extract_features).tolist()
)

# Extract hostname features
X_hostname = pd.DataFrame(
    df["url"].apply(extract_hostname_features).tolist()
)

# hostname_is_ip duplicates the existing ip_address_used feature.
# Therefore, we only add the three genuinely new features.
X_hostname = X_hostname[
    [
        "brand_keyword_present",
        "brand_in_registered_domain",
        "suspicious_subdomain"
    ]
]

# Combine original and new features
X_enhanced = pd.concat(
    [X_original, X_hostname],
    axis=1
)

# Extract registered-domain groups for unseen-domain testing
from urllib.parse import urlparse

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


def evaluate(name, X_train, X_test, y_train, y_test):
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
    print("-" * 48)

    print(f"Accuracy:  {accuracy_score(y_test, predictions) * 100:.2f}%")
    print(f"Precision: {precision_score(y_test, predictions, zero_division=0) * 100:.2f}%")
    print(f"Recall:    {recall_score(y_test, predictions, zero_division=0) * 100:.2f}%")
    print(f"F1 Score:  {f1_score(y_test, predictions, zero_division=0) * 100:.2f}%")
    print(f"Brier Score: {brier_score_loss(y_test, phishing_probabilities):.5f}")


# ------------------------------------------------
# TEST 1: Random split
# ------------------------------------------------

indices = range(len(df))

train_idx, test_idx = train_test_split(
    list(indices),
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nRANDOM SPLIT COMPARISON")

evaluate(
    "MODEL A - ORIGINAL 17 FEATURES",
    X_original.iloc[train_idx],
    X_original.iloc[test_idx],
    y.iloc[train_idx],
    y.iloc[test_idx]
)

evaluate(
    "MODEL B - ORIGINAL + 3 HOSTNAME FEATURES",
    X_enhanced.iloc[train_idx],
    X_enhanced.iloc[test_idx],
    y.iloc[train_idx],
    y.iloc[test_idx]
)


# ------------------------------------------------
# TEST 2: Registered-domain-based split
# ------------------------------------------------

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_idx, test_idx = next(
    splitter.split(X_original, y, groups=groups)
)

y_train = y.iloc[train_idx]
y_test = y.iloc[test_idx]

print("\nREGISTERED-DOMAIN SPLIT CLASS DISTRIBUTION")
print("Training:")
print(y_train.value_counts().to_string())
print("Testing:")
print(y_test.value_counts().to_string())

if y_train.nunique() < 2 or y_test.nunique() < 2:
    raise ValueError("Hostname split must contain both classes.")

print("\nREGISTERED-DOMAIN SPLIT COMPARISON")

evaluate(
    "MODEL A - ORIGINAL 17 FEATURES",
    X_original.iloc[train_idx],
    X_original.iloc[test_idx],
    y_train,
    y_test
)

evaluate(
    "MODEL B - ORIGINAL + 3 HOSTNAME FEATURES",
    X_enhanced.iloc[train_idx],
    X_enhanced.iloc[test_idx],
    y_train,
    y_test
)

print("\nREGISTERED-DOMAIN EXPERIMENT COMPLETED.")
print("Production model was not changed.")
