import joblib
import pandas as pd

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "permission_risk_model.joblib"

# Load the trained model
model_data = joblib.load(MODEL_PATH)
model = model_data["model"]
features = model_data["features"]

PERMISSION_INFO = {
    "camera": "Can access the device camera.",
    "microphone": "Can access the device microphone.",
    "location": "Can access the device location.",
    "contacts": "Can access saved contacts.",
    "sms": "Can access SMS-related information.",
    "storage": "Can access supported device storage.",
    "internet": "Can communicate over the internet."
}


def analyse_permissions(app_name, permissions):

    # Validate permission fields
    if not isinstance(permissions, dict):
        raise ValueError("Permissions must be provided as an object.")

    for feature in features:
        value = permissions.get(feature)

        if type(value) is not int or value not in [0, 1]:
            raise ValueError(
                f"{feature} must be either 0 or 1."
            )

    # Prepare model input
    input_data = pd.DataFrame(
        [[permissions[feature] for feature in features]],
        columns=features
    )

    # Predict risk
    prediction = model.predict(input_data)[0]

    # Explain granted permissions
    granted_permissions = [
        {
            "permission": feature,
            "description": PERMISSION_INFO[feature]
        }
        for feature in features
        if permissions[feature] == 1
    ]

    # Generate security observations
    observations = []

    if permissions["camera"] and permissions["microphone"]:
        observations.append(
            "Camera and microphone are both available. "
            "Review whether both are necessary."
        )

    if permissions["location"] and permissions["contacts"]:
        observations.append(
            "Location and contacts are both available. "
            "Review whether both are required."
        )

    if permissions["contacts"] and permissions["sms"]:
        observations.append(
            "Contacts and SMS access are both available. "
            "Review access to personal communication data."
        )

    if permissions["location"]:
        observations.append(
            "Check whether location access is needed continuously "
            "or only while using the application."
        )

    if not observations:
        observations.append(
            "No predefined sensitive permission combination was detected. "
            "This does not guarantee that the application is safe."
        )

    return {
        "application_name": app_name,
        "predicted_risk": prediction,
        "granted_permissions": granted_permissions,
        "security_observations": observations,
        "recommendations": [
            "Review permissions that are unnecessary for the application's purpose.",
            "Check the application developer and privacy policy.",
            "Revoke permissions that are not required."
        ],
        "model_note": (
            "Experimental prediction based on a small synthetic dataset. "
            "Not a verified security assessment."
        )
    }