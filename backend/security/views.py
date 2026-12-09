
from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
from django.utils import timezone

from ml.phishing_detection.predict import predict_url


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