import joblib
import pandas as pd

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "permission_risk_model.joblib"

# Load trained model
model_data = joblib.load(MODEL_PATH)
model = model_data["model"]
features = model_data["features"]

permission_info = {
    "camera": "Can access the device camera.",
    "microphone": "Can access the device microphone.",
    "location": "Can access the device location.",
    "contacts": "Can access saved contacts.",
    "sms": "Can access SMS-related information.",
    "storage": "Can access supported device storage.",
    "internet": "Can communicate over the internet."
}

print("\nPHONEGUARD AI - APP PERMISSION RISK ANALYSER")
print("=" * 55)

app_name = input("Enter application name: ")

permissions = {}

for feature in features:
    while True:
        value = input(
            f"Does the app have {feature} permission? (1=Yes, 0=No): "
        ).strip()

        if value in ["0", "1"]:
            permissions[feature] = int(value)
            break

        print("Please enter only 1 or 0.")

# Prepare input for the model
input_data = pd.DataFrame([permissions], columns=features)

# Predict risk level
prediction = model.predict(input_data)[0]

print("\n" + "=" * 55)
print("APPLICATION:", app_name)
print("PREDICTED RISK LEVEL:", prediction.upper())

# Explain granted permissions
print("\nPERMISSION ANALYSIS")
granted = [name for name, value in permissions.items() if value == 1]

if granted:
    for permission in granted:
        print(f"- {permission.upper()}: {permission_info[permission]}")
else:
    print("No listed permissions were selected.")

# Identify combinations that deserve review
print("\nSECURITY OBSERVATIONS")
observations = []

if permissions["camera"] and permissions["microphone"]:
    observations.append(
        "Camera and microphone are both available. Review whether "
        "both are necessary for the app's purpose."
    )

if permissions["location"] and permissions["contacts"]:
    observations.append(
        "Location and contacts are both available. Consider whether "
        "the app genuinely needs access to both."
    )

if permissions["contacts"] and permissions["sms"]:
    observations.append(
        "Contacts and SMS access are both available. Review the "
        "app's need for access to personal communication data."
    )

if permissions["location"]:
    observations.append(
        "Check whether location access is needed continuously or "
        "only while using the app."
    )

if not observations:
    observations.append(
        "No predefined sensitive permission combination was detected. "
        "This does not guarantee that the app is safe."
    )

for number, observation in enumerate(observations, start=1):
    print(f"{number}. {observation}")

# Recommendations
print("\nRECOMMENDATIONS")
print("- Review permissions that are unnecessary for the app's purpose.")
print("- Check the app developer and its privacy policy.")
print("- Revoke permissions that are not required.")

print("\n" + "=" * 55)
print("NOTE:")
print("The risk prediction uses a small synthetic training dataset.")
print("Permission observations are rule-based explanations.")
print("This is an educational prototype, not a verified security audit.")
print("=" * 55)
