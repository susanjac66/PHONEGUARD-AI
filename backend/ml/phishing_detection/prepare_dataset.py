
import pandas as pd
from ml.phishing_detection.feature_extractor import extract_features

# Dataset location
DATASET_PATH = "ml/phishing_detection/dataset/PhishFusion.csv"

print("Loading phishing dataset...")

# Load original dataset
df = pd.read_csv(DATASET_PATH)

print("Original dataset shape:", df.shape)

# Remove duplicate URLs
df = df.drop_duplicates(subset="url", keep="first").copy()

print("After removing duplicates:", df.shape)

# Extract features from every URL
print("\nExtracting URL features...")

features = df["url"].apply(extract_features)

# Convert extracted features into a DataFrame
X = pd.DataFrame(features.tolist())

# Target labels
y = df["phishing"].astype(int)

# Combine features and labels
prepared_data = X.copy()
prepared_data["phishing"] = y.values

# Save prepared dataset
OUTPUT_PATH = "ml/phishing_detection/dataset/prepared_phishing_data.csv"

prepared_data.to_csv(OUTPUT_PATH, index=False)

print("\nDataset preparation completed!")
print("Total records:", len(prepared_data))
print("Total features:", len(X.columns))
print("Feature columns:", X.columns.tolist())
print("\nLabel distribution:")
print(y.value_counts())
print("\nSaved to:", OUTPUT_PATH)
