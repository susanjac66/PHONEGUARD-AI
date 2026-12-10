import joblib
import pandas as pd

from pathlib import Path
from sklearn.ensemble import IsolationForest

BASE_DIR = Path(__file__).resolve().parent

DATASET_PATH = BASE_DIR / "dataset" / "security_events.csv"
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "anomaly_detection_model.joblib"

# Load dataset
df = pd.read_csv(DATASET_PATH)

# Select input features
features = [
    "failed_logins",
    "login_hour",
    "data_transfer_mb",
    "network_requests",
    "new_device",
    "unusual_location"
]

# Validate dataset
if df[features].isnull().any().any():
    raise ValueError("Dataset contains missing values.")

if not all(pd.api.types.is_numeric_dtype(df[col]) for col in features):
    raise ValueError("All input features must be numeric.")

X = df[features]

# Create Isolation Forest model
model = IsolationForest(
    n_estimators=200,
    contamination=0.30,
    random_state=42
)

# Train model
model.fit(X)

# Detect anomalies in training records
predictions = model.predict(X)

normal_count = int((predictions == 1).sum())
anomaly_count = int((predictions == -1).sum())

# Save trained model
MODEL_DIR.mkdir(parents=True, exist_ok=True)

model_data = {
    "model": model,
    "features": features
}

joblib.dump(model_data, MODEL_PATH)

print("PHONEGUARD AI - ANOMALY DETECTION")
print("--------------------------------")
print("Dataset records:", len(df))
print("Features used:", len(features))
print("Normal records:", normal_count)
print("Anomalous records:", anomaly_count)
print("Model algorithm: Isolation Forest")
print("Model saved successfully!")
print("Saved location:", MODEL_PATH)
