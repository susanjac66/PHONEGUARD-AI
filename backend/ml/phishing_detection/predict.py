
import joblib
import pandas as pd

from ml.phishing_detection.feature_extractor import extract_features


MODEL_PATH = "ml/phishing_detection/phishing_model.joblib"


# Load the trained model
bundle = joblib.load(MODEL_PATH)

model = bundle["model"]
feature_names = bundle["feature_names"]


def predict_url(url):

    url = str(url).strip()

    if not url:
        raise ValueError("Please enter a URL.")

    # Extract URL features
    features = extract_features(url)

    # Arrange features in the same training order
    input_data = pd.DataFrame(
        [features],
        columns=feature_names
    )

    # Predict URL category
    prediction = int(model.predict(input_data)[0])

    # Get estimated phishing probability
    probabilities = model.predict_proba(input_data)[0]
    phishing_index = list(model.classes_).index(1)

    phishing_probability = probabilities[phishing_index] * 100

    result = {
        "url": url,
        "prediction": prediction,
        "status": "PHISHING" if prediction == 1 else "LEGITIMATE",
        "phishing_probability": round(
            float(phishing_probability), 2
        )
    }

    return result
