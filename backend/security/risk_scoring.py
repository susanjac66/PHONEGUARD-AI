
def calculate_security_risk(scan_results):
    """
    Calculate an overall smartphone security risk score
    based on the results of PHONEGUARD AI security modules.

    Score: 0 (lowest risk) to 100 (highest risk).
    """

    score = 0
    observations = []
    recommendations = []
    module_scores = {}

    
    # 1. Phishing URL Detection
    phishing = scan_results.get("phishing", {})
    if phishing:
        phishing_status = phishing.get("status", "").lower()
        prediction = phishing.get("prediction", 0)

        if phishing_status == "phishing" or prediction == 1:
            module_scores["phishing"] = 25
            observations.append("A high-risk phishing URL was detected.")
            recommendations.append(
                "Avoid opening suspicious links and verify website addresses."
            )
        else:
            module_scores["phishing"] = 0


    
    # 2. App Permission Risk
    permissions = scan_results.get("permissions", {})
    if permissions:
        risk = str(
            permissions.get("predicted_risk", "")
        ).lower()

        if risk == "high":
            module_scores["permissions"] = 20
            observations.append(
                "The application has high-risk permissions."
            )
            recommendations.append(
                "Review unnecessary camera, microphone and location permissions."
            )
        elif risk == "moderate":
            module_scores["permissions"] = 10
            observations.append(
                "Some application permissions need review."
            )
        else:
            module_scores["permissions"] = 0


    # 3. Security Anomaly Detection
    anomaly = scan_results.get("anomaly", {})
    if anomaly:
        status = anomaly.get("status", "").lower()
        risk = anomaly.get("risk_level", "").lower()

        if "anomaly" in status or risk == "high":
            module_scores["anomaly"] = 20
            observations.append("Unusual security activity was detected.")
            recommendations.append(
                "Review recent login activity and investigate unusual behaviour."
            )
        else:
            module_scores["anomaly"] = 0

    # 4. Password Strength
    password = scan_results.get("password", {})
    if password:
        strength = password.get("strength", "").lower()

        if strength == "weak":
            module_scores["password"] = 15
            observations.append("A weak password was reported.")
            recommendations.append(
                "Use a long, unique password with a mix of character types."
            )
        elif strength == "moderate":
            module_scores["password"] = 7
            observations.append("Password strength could be improved.")
        else:
            module_scores["password"] = 0

        # 5. Data Breach Check
    breach = scan_results.get("breach", {})
    if breach:
        if breach.get("breached", False):
            module_scores["breach"] = 10
            observations.append(
                "A matching record exists in the demo breach database."
            )
            recommendations.append(
                "Change affected credentials and enable multi-factor authentication."
            )
        else:
            module_scores["breach"] = 0

    # 6. Wi-Fi Security Assessment
    wifi = scan_results.get("wifi", {})
    if wifi:
        wifi_risk = wifi.get("risk_level", "").lower()
        wifi_score = wifi.get("risk_score", 0)

        if wifi_risk == "critical":
            module_scores["wifi"] = 10
        elif wifi_risk == "high":
            module_scores["wifi"] = 8
        elif wifi_risk == "moderate":
            module_scores["wifi"] = 4
        else:
            module_scores["wifi"] = 0

        if wifi_score > 15:
            observations.append("The Wi-Fi configuration has security weaknesses.")
            recommendations.append(
                "Use WPA2 or WPA3, disable WPS and update router firmware."
            )

    # Calculate final score
    score = min(sum(module_scores.values()), 100)

    # Determine overall risk level
    if score <= 15:
        risk_level = "Low"
    elif score <= 40:
        risk_level = "Moderate"
    elif score <= 65:
        risk_level = "High"
    else:
        risk_level = "Critical"

    return {
        "overall_risk_score": score,
        "risk_level": risk_level,
        "module_scores": module_scores,
        "observations": observations,
        "recommendations": recommendations,
        "assessment_type": "Combined Security Risk Assessment",
        "note": (
            "This score is based only on the supplied module results. "
            "It is an indicative assessment, not a guarantee of device security."
        )
    }
