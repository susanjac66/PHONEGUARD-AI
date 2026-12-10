from django.urls import path
from . import views

urlpatterns = [
    path('health/', views.health_check, name='health_check'),

    path(
        'phishing-detection/',
        views.phishing_detection,
        name='phishing_detection'
    ),

    path(
        'permission-risk/',
        views.permission_risk_analysis,
        name='permission_risk_analysis'
    ),

    path(
        'anomaly-detection/',
        views.anomaly_detection,
        name='anomaly_detection'
    ),
]
