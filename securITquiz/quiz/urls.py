"""
App-level URL configuration for the quiz application (JSON API routes).
"""

from django.urls import path
from . import views


urlpatterns = [
    path('api/quizzes/', views.api_quizzes, name='api_quizzes'),
]
