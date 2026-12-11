
from django.utils import timezone


def generate_security_alerts(scan_results):
    alerts = []
    timestamp = timezone.now().isoformat()

    def add_alert(module, severity, title, description, recommendation):
        alerts.append({
            "alert_id": f"{module}-{len(alerts) + 1}",
            "module": module,
            "severity": severity,
            "title": title,
            "description": description,
            "recommendation": recommendation,
            "timestamp": timestamp,
        })

    # 1. Phishing URL Detection
    phishing = scan_results.get("phishing") or {}
    if isinstance(phishing, dict):
        phishing_status = str(phishing.get("status", "")).lower()

        if phishing_status == "phishing" or phishing.get("prediction") == 1:
            add_alert(
                "Phishing Detection",
                "Critical",
                "Phishing URL Detected",
                "A submitted URL was classified as potentially malicious.",
                "Avoid opening the URL and verify the website address."
            )

    # 2. App Permission Risk
    permissions = scan_results.get("permissions") or {}
    if isinstance(permissions, dict):
        permission_risk = str(
            permissions.get("predicted_risk", "")
        ).lower()

        if permission_risk == "high":
            add_alert(
                "App Permission Analysis",
                "High",
                "High-Risk App Permissions",
                "The submitted application permissions were classified as high risk.",
                "Review unnecessary camera, microphone, location and other permissions."
            )
        elif permission_risk == "moderate":
            add_alert(
                "App Permission Analysis",
                "Moderate",
                "Application Permissions Need Review",
                "Some submitted application permissions may require attention.",
                "Review the permissions granted to the application."
            )

    # 3. Security Anomaly Detection
    anomaly = scan_results.get("anomaly") or {}
    if isinstance(anomaly, dict):
        anomaly_status = str(anomaly.get("status", "")).lower()
        anomaly_risk = str(anomaly.get("risk_level", "")).lower()

        if "anomaly" in anomaly_status or anomaly_risk == "high":
            add_alert(
                "Anomaly Detection",
                "High",
                "Unusual Security Activity",
                "The submitted activity data was classified as anomalous.",
                "Review recent login activity and investigate unusual behaviour."
            )

    # 4. Password Strength
    password = scan_results.get("password") or {}
    if isinstance(password, dict):
        password_strength = str(
            password.get("strength", "")
        ).lower()

        if password_strength == "weak":
            add_alert(
                "Password Security",
                "High",
                "Weak Password Detected",
                "The submitted password received a weak strength rating.",
                "Use a longer, unique password with a combination of character types."
            )
        elif password_strength == "moderate":
            add_alert(
                "Password Security",
                "Moderate",
                "Password Strength Can Improve",
                "The submitted password received a moderate strength rating.",
                "Consider using a longer and more unique password."
            )

    # 5. Data Breach Check
    breach = scan_results.get("breach") or {}
    if isinstance(breach, dict) and breach.get("breached", False):
        add_alert(
            "Data Breach Checker",
            "High",
            "Matching Demo Breach Record",
            "A matching record was found in the PhoneGuard demonstration database.",
            "Change affected credentials and enable multi-factor authentication."
        )

    # 6. Wi-Fi Security Assessment
    wifi = scan_results.get("wifi") or {}
    if isinstance(wifi, dict):
        wifi_risk = str(wifi.get("risk_level", "")).lower()

        if wifi_risk == "critical":
            severity = "Critical"
        elif wifi_risk == "high":
            severity = "High"
        elif wifi_risk == "moderate":
            severity = "Moderate"
        else:
            severity = None

        if severity:
            add_alert(
                "Wi-Fi Security",
                severity,
                "Wi-Fi Configuration Risk",
                "The submitted Wi-Fi configuration was classified as "
                + severity.lower() + " risk.",
                "Use WPA2 or WPA3, disable WPS and update router firmware."
            )

    return {
        "alert_count": len(alerts),
        "monitoring_status": "Alerts Generated" if alerts else "No Alerts",
        "alerts": alerts,
        "generated_at": timestamp,
        "note": (
            "Alerts are generated from submitted scanner results. "
            "They do not represent continuous monitoring of a real device."
        )
    }
