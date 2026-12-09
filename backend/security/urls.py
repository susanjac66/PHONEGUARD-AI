
from django.urls import path
from . import views

urlpatterns = [
    path('health/', views.health_check, name='health_check'),

    path(
        'phishing-detection/',
        views.phishing_detection,
        name='phishing_detection'
    ),
]