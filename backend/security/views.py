from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
from django.utils import timezone

from ml.phishing_detection.predict import predict_url
from ml.permission_risk.inference import analyse_permissions
from ml.anomaly_detection.predict import detect_anomaly

from .wifi_security import assess_wifi_security
from .risk_scoring import calculate_security_risk
from .threat_monitoring import generate_security_alerts

from .simulation_lab import (
    get_simulation_scenarios,
    evaluate_simulation
)

from .ai_assistant import ask_ai_assistant
from rest_framework.exceptions import APIException

@api_view(['GET'])
def health_check(request):

    return Response({
        "project": "PHONEGUARD AI",
        "status": "online",
        "message": "Security system is running successfully.",
        "version": "1.0.0",
        "timestamp": timezone.now()
    })


@api_view(['POST'])
def phishing_detection(request):

    url = request.data.get("url", "")

    if not isinstance(url, str) or not url.strip():
        return Response(
            {"error": "Please provide a valid URL."},
            status=status.HTTP_400_BAD_REQUEST
        )

    try:
        result = predict_url(url)

        return Response(result, status=status.HTTP_200_OK)

    except ValueError as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_400_BAD_REQUEST
        )


@api_view(['POST'])
def permission_risk_analysis(request):

    app_name = request.data.get("app_name", "")
    permissions = request.data.get("permissions")

    if not isinstance(app_name, str) or not app_name.strip():
        return Response(
            {"error": "Please provide a valid application name."},
            status=status.HTTP_400_BAD_REQUEST
        )

    try:
        result = analyse_permissions(app_name.strip(), permissions)

        return Response(result, status=status.HTTP_200_OK)

    except ValueError as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_400_BAD_REQUEST
        )


@api_view(['POST'])
def anomaly_detection(request):

    activity = request.data.get("activity")

    try:
        result = detect_anomaly(activity)

        return Response(result, status=status.HTTP_200_OK)

    except ValueError as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_400_BAD_REQUEST
        )



@api_view(['POST'])
def data_breach_check(request):
    from django.core.validators import validate_email
    from django.core.exceptions import ValidationError

    email = request.data.get("email", "")

    if not isinstance(email, str):
        return Response(
            {"error": "Please provide a valid email address."},
            status=status.HTTP_400_BAD_REQUEST
        )

    email = email.strip().lower()

    try:
        validate_email(email)
    except ValidationError:
        return Response(
            {"error": "Please enter a valid email address."},
            status=status.HTTP_400_BAD_REQUEST
        )

    # Local demonstration database (fictional records)
    demo_database = {
        "demo.user@example.com": [
            {
                "name": "PhoneGuard Demo Breach",
                "title": "PhoneGuard Demo Breach",
                "domain": "example.com",
                "breach_date": "2024-05-10",
                "data_exposed": [
                    "Email addresses",
                    "Usernames",
                    "Password hints"
                ],
                "is_verified": False,
            }
        ],
        "sample.user@example.com": [
            {
                "name": "Sample Website Demo",
                "title": "Sample Website Demo",
                "domain": "example.com",
                "breach_date": "2023-08-15",
                "data_exposed": [
                    "Email addresses",
                    "Phone numbers"
                ],
                "is_verified": False,
            }
        ],
    }

    breaches = demo_database.get(email, [])

    return Response({
        "email": email,
        "breached": len(breaches) > 0,
        "breach_count": len(breaches),
        "breaches": breaches,
        "demo_mode": True,
        "source": "PHONEGUARD AI Local Demonstration Database",
        "message": (
            "Matching simulated breach records were found in the local demo database."
            if breaches
            else "No matching records were found in the local demo database. This does not mean the email is safe."
        )
    })


@api_view(['POST'])
def wifi_security_assessment(request):
    network_data = request.data

    try:
        result = assess_wifi_security(network_data)

        return Response(
            result,
            status=status.HTTP_200_OK
        )

    except ValueError as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_400_BAD_REQUEST
        )

@api_view(['POST'])
def security_risk_assessment(request):
    scan_results = request.data

    try:
        result = calculate_security_risk(scan_results)
        return Response(result, status=status.HTTP_200_OK)

    except (TypeError, ValueError) as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_400_BAD_REQUEST
        )

@api_view(['POST'])
def threat_monitoring(request):
    scan_results = request.data

    try:
        result = generate_security_alerts(scan_results)
        return Response(result, status=status.HTTP_200_OK)

    except (TypeError, ValueError) as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_400_BAD_REQUEST
        )


@api_view(['GET'])
def simulation_scenarios(request):
    """
    Get all cybersecurity simulation scenarios.
    """
    result = get_simulation_scenarios()
    return Response(result, status=status.HTTP_200_OK)


@api_view(['POST'])
def submit_simulation_answer(request):
    """
    Evaluate the user's selected simulation answer.
    """
    scenario_id = request.data.get('scenario_id')
    selected_answer = request.data.get('selected_answer')

    try:
        result = evaluate_simulation(
            scenario_id,
            selected_answer
        )

        return Response(
            result,
            status=status.HTTP_200_OK
        )

    except ValueError as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_400_BAD_REQUEST
        )


@api_view(['POST'])
def ai_chat(request):
    message = request.data.get('message', '')
    scan_context = request.data.get('scan_context')

    try:
        result = ask_ai_assistant(
            message,
            scan_context
        )

        return Response(
            result,
            status=status.HTTP_200_OK
        )

    except ValueError as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_400_BAD_REQUEST
        )

    except RuntimeError as error:
        return Response(
            {"error": str(error)},
            status=status.HTTP_503_SERVICE_UNAVAILABLE
        )
