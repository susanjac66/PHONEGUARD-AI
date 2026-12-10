import pandas as pd
import joblib

from pathlib import Path
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

# Define project paths
BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "dataset" / "app_permissions.csv"
MODEL_PATH = BASE_DIR / "models" / "permission_risk_model.joblib"

# Load dataset
df = pd.read_csv(DATASET_PATH)

print("PHONEGUARD AI - APP PERMISSION RISK CLASSIFICATION")
print("=" * 55)

# Separate features and target
X = df.drop(columns=["app_name", "risk_level"])
y = df["risk_level"]

# Split dataset into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

# Create Decision Tree model
model = DecisionTreeClassifier(
    max_depth=4,
    random_state=42,
    class_weight="balanced"
)

# Train model
model.fit(X_train, y_train)

# Make predictions
y_pred = model.predict(X_test)

# Evaluate model
accuracy = accuracy_score(y_test, y_pred)

print("\nModel training completed!")
print(f"Training records: {len(X_train)}")
print(f"Testing records: {len(X_test)}")
print(f"Accuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")
print(classification_report(y_test, y_pred, zero_division=0))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# Save trained model and feature information
model_data = {
    "model": model,
    "features": list(X.columns),
    "classes": list(model.classes_)
}

joblib.dump(model_data, MODEL_PATH)

print("\nModel saved successfully!")
print(f"Model location: {MODEL_PATH}")
print("\nNOTE: This is an educational prototype trained on synthetic data.")
