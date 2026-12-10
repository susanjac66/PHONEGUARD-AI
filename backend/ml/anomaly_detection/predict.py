import joblib
import pandas as pd

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "anomaly_detection_model.joblib"

model_data = joblib.load(MODEL_PATH)

model = model_data["model"]
features = model_data["features"]


def detect_anomaly(activity):

    if not isinstance(activity, dict):
        raise ValueError("Activity must be provided as an object.")

    for feature in features:
        value = activity.get(feature)

        if type(value) not in (int, float):
            raise ValueError(f"{feature} must be numeric.")

        if value < 0:
            raise ValueError(f"{feature} cannot be negative.")

    if activity["login_hour"] > 23:
        raise ValueError("login_hour must be between 0 and 23.")

    for feature in ["new_device", "unusual_location"]:
        if activity[feature] not in [0, 1]:
            raise ValueError(f"{feature} must be either 0 or 1.")

    input_data = pd.DataFrame(
        [[activity[feature] for feature in features]],
        columns=features
    )

    prediction = model.predict(input_data)[0]
    anomaly_score = model.decision_function(input_data)[0]

    if prediction == -1:
        status = "Anomaly Detected"
        risk_level = "High"
        message = "This activity differs from the patterns learned by the model."
    else:
        status = "Normal Activity"
        risk_level = "Low"
        message = "This activity resembles patterns learned by the model."

    return {
        "status": status,
        "risk_level": risk_level,
        "anomaly_score": round(float(anomaly_score), 4),
        "activity": activity,
        "message": message,
        "model_note": (
            "Experimental anomaly detection using a small synthetic dataset. "
            "A prediction is not proof of malicious activity."
        )
    }


if __name__ == "__main__":

    print("PHONEGUARD AI - SECURITY ANOMALY DETECTION")

    activity = {}

    for feature in features:
        activity[feature] = float(input(f"Enter {feature}: "))

        if activity[feature].is_integer():
            activity[feature] = int(activity[feature])

    try:
        result = detect_anomaly(activity)

        print("\nANALYSIS RESULT")
        print("----------------")
        for key, value in result.items():
            print(f"{key}: {value}")

    except ValueError as error:
        print("Error:", error)
