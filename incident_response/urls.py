from django.urls import path
from . import views

app_name = 'incident_response'

urlpatterns = [
    path('incidents/', views.incidents, name='incidents'),
]
