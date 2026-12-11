
def assess_wifi_security(network_data):
    """
    Assess Wi-Fi security based on user-provided network settings.
    This is a rule-based assessment, not a live router scan.
    """

    if not isinstance(network_data, dict):
        raise ValueError("Invalid network information.")

    encryption = network_data.get("encryption", "")
    password_protected = network_data.get("password_protected")
    wps_enabled = network_data.get("wps_enabled")
    default_credentials = network_data.get("default_credentials")
    firmware_outdated = network_data.get("firmware_outdated")

    valid_encryption = ["WPA3", "WPA2", "WPA", "WEP", "OPEN"]

    encryption = str(encryption).strip().upper()

    if encryption not in valid_encryption:
        raise ValueError(
            "Select a valid encryption type: WPA3, WPA2, WPA, WEP or OPEN."
        )

    boolean_fields = {
        "password_protected": password_protected,
        "wps_enabled": wps_enabled,
        "default_credentials": default_credentials,
        "firmware_outdated": firmware_outdated,
    }

    for field, value in boolean_fields.items():
        if not isinstance(value, bool):
            raise ValueError(
                f"{field} must be true or false."
            )

    risk_score = 0
    observations = []
    recommendations = []

    # Encryption assessment
    if encryption == "WPA3":
        observations.append("WPA3 encryption is enabled.")
    elif encryption == "WPA2":
        risk_score += 10
        observations.append("WPA2 encryption is enabled.")
        recommendations.append(
            "Consider upgrading to WPA3 if your router supports it."
        )
    elif encryption == "WPA":
        risk_score += 35
        observations.append("Older WPA encryption is being used.")
        recommendations.append(
            "Upgrade to WPA2 or WPA3 encryption."
        )
    elif encryption == "WEP":
        risk_score += 45
        observations.append("WEP encryption is outdated and weak.")
        recommendations.append(
            "Replace WEP with WPA2 or WPA3 immediately."
        )
    elif encryption == "OPEN":
        risk_score += 50
        observations.append("The Wi-Fi network has no encryption.")
        recommendations.append(
            "Enable WPA2 or WPA3 encryption and set a strong password."
        )

    # Password assessment
    if not password_protected:
        risk_score += 25
        observations.append("The network is not password-protected.")
        recommendations.append(
            "Set a strong Wi-Fi password."
        )
    else:
        observations.append("The network is password-protected.")

    # WPS assessment
    if wps_enabled:
        risk_score += 15
        observations.append("WPS is enabled.")
        recommendations.append(
            "Disable WPS if it is not required."
        )
    else:
        observations.append("WPS is disabled.")

    # Default credentials assessment
    if default_credentials:
        risk_score += 20
        observations.append("Default router credentials are in use.")
        recommendations.append(
            "Change the router's default administrator username and password."
        )
    else:
        observations.append("Default router credentials are not in use.")

    # Firmware assessment
    if firmware_outdated:
        risk_score += 15
        observations.append("Router firmware may be outdated.")
        recommendations.append(
            "Install the latest firmware update from the router manufacturer."
        )
    else:
        observations.append("Router firmware is reported as up to date.")

    risk_score = min(risk_score, 100)

    if risk_score <= 15:
        risk_level = "Low"
    elif risk_score <= 40:
        risk_level = "Moderate"
    elif risk_score <= 65:
        risk_level = "High"
    else:
        risk_level = "Critical"

    if not recommendations:
        recommendations.append(
            "Continue using strong security settings and keep router firmware updated."
        )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "encryption": encryption,
        "observations": observations,
        "recommendations": recommendations,
        "assessment_type": "Rule-Based Wi-Fi Security Assessment",
        "note": (
            "This assessment uses user-provided network settings. "
            "It does not scan or verify the actual router."
        )
    }
