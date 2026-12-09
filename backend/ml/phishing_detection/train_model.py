
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

# Load prepared dataset
DATASET_PATH = "ml/phishing_detection/dataset/prepared_phishing_data.csv"

print("Loading prepared dataset...")

df = pd.read_csv(DATASET_PATH)

# Separate input features and target
X = df.drop(columns=["phishing"])
y = df["phishing"]

print("Dataset loaded:", df.shape)

# Split dataset into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))

# Create Random Forest model
print("\nTraining Random Forest model...")

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=2
)

# Train the model
model.fit(X_train, y_train)

print("Model training completed!")

# Make predictions
y_pred = model.predict(X_test)

# Evaluate model
print("\n========== MODEL EVALUATION ==========")

print("Accuracy:", round(accuracy_score(y_test, y_pred) * 100, 2), "%")

print("Precision:", round(precision_score(y_test, y_pred) * 100, 2), "%")

print("Recall:", round(recall_score(y_test, y_pred) * 100, 2), "%")

print("F1 Score:", round(f1_score(y_test, y_pred) * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

print("Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# Save trained model and feature names
MODEL_PATH = "ml/phishing_detection/phishing_model.joblib"

joblib.dump(
    {
        "model": model,
        "feature_names": X.columns.tolist()
    },
    MODEL_PATH
)

print("\nTrained model saved successfully!")
print("Location:", MODEL_PATH)
