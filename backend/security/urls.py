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

    path(
        'data-breach-check/',
        views.data_breach_check,
        name='data_breach_check'
    ),

    path(
        'wifi-security-assessment/',
        views.wifi_security_assessment,
        name='wifi_security_assessment'
    ),
    path(
    'security-risk-assessment/',
    views.security_risk_assessment,
    name='security_risk_assessment'
    ),
    path(
    'threat-monitoring/',
    views.threat_monitoring,
    name='threat_monitoring'
   ),
   path(
    'simulation-scenarios/',
    views.simulation_scenarios,
    name='simulation_scenarios'
   ),
   path(
    'submit-simulation-answer/',
    views.submit_simulation_answer,
    name='submit_simulation_answer'
   ),
   path(
    'ai-assistant/',
    views.ai_chat,
    name='ai_assistant'
   ),
]
