from django.urls import path
from . import views

app_name = 'sql_detection'

urlpatterns = [
    path('', views.detect, name='detect'),
    path('analyze/', views.analyze, name='analyze'),
    path('report/', views.report_incident, name='report'),
    path('update_status/', views.update_status, name='update_status'),
    path('incidents/', views.get_incidents, name='incidents'),
]
