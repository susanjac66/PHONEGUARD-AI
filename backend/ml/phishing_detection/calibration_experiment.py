
import pandas as pd

from ml.phishing_detection.feature_extractor import extract_features
from ml.phishing_detection.predict import model, feature_names

from sklearn.model_selection import train_test_split
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import brier_score_loss, log_loss
from sklearn.frozen import FrozenEstimator


# Load the prepared dataset
df = pd.read_csv(
    "ml/phishing_detection/dataset/prepared_phishing_data.csv"
)

X = df.drop(columns=["phishing"])
y = df["phishing"].astype(int)

X = X[feature_names]

# Split into training/calibration and final evaluation sets
X_cal, X_test, y_cal, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Split the calibration data again
X_calibration, X_unused, y_calibration, y_unused = train_test_split(
    X_cal,
    y_cal,
    test_size=0.50,
    random_state=42,
    stratify=y_cal
)

# Calibrate the existing trained model without retraining it
calibrated_model = CalibratedClassifierCV(
    estimator=FrozenEstimator(model),
    method="sigmoid"
)

calibrated_model.fit(X_calibration, y_calibration)


def get_phishing_probabilities(classifier, data):
    probabilities = classifier.predict_proba(data)
    phishing_index = list(classifier.classes_).index(1)
    return probabilities[:, phishing_index]


# Compare on the untouched final test set
original_probabilities = get_phishing_probabilities(
    model, X_test
)

calibrated_probabilities = get_phishing_probabilities(
    calibrated_model, X_test
)

print("\nPROBABILITY CALIBRATION RESULTS")
print("=" * 45)

print("\nOriginal Model")
print("Brier Score:", round(
    brier_score_loss(y_test, original_probabilities), 5
))
print("Log Loss:", round(
    log_loss(y_test, original_probabilities), 5
))

print("\nCalibrated Model")
print("Brier Score:", round(
    brier_score_loss(y_test, calibrated_probabilities), 5
))
print("Log Loss:", round(
    log_loss(y_test, calibrated_probabilities), 5
))


# Test familiar URLs
test_urls = [
    "https://google.com",
    "https://www.microsoft.com",
    "https://www.wikipedia.org"
]

print("\nKNOWN WEBSITE EXPERIMENT")
print("=" * 45)

for url in test_urls:
    features = extract_features(url)
    input_data = pd.DataFrame([features], columns=feature_names)

    original = get_phishing_probabilities(model, input_data)[0]
    calibrated = get_phishing_probabilities(
        calibrated_model, input_data
    )[0]

    print(f"\nURL: {url}")
    print(f"Original probability: {original * 100:.2f}%")
    print(f"Calibrated probability: {calibrated * 100:.2f}%")

print("\nEXPERIMENT COMPLETED.")
print("Production model was not changed.")
