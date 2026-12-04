import logging
from django.shortcuts import render, redirect
from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.models import User
from .models import SQLInjectionLog, IncidentReport
from .utils import SQLInjectionDetector
import json

@login_required
def detect(request):
    """Detect SQL injection in a single query."""
    if request.method == 'POST':
        query = request.POST.get('sql_query', '').strip()
        if query:
            try:
                detector = SQLInjectionDetector()
                result = detector.detect_sql_injection(query)
                
                # Save to database
                sql_log = SQLInjectionLog.objects.create(
                    query=query,
                    total_score=result['total_score'],
                    severity=result['severity'],
                    is_suspicious=result['is_suspicious'],
                    detection_methods=result['detection_methods'],
                    regex_score=result['regex_score'],
                    ml_score=result['ml_score']
                )
                
                # Prepare context for template
                context = {
                    'query': query,
                    'result': result,
                    'regex_score': result['regex_score'],
                    'ml_score': result['ml_score'],
                    'total_score': result['total_score'],
                    'severity': result['severity'],
                    'is_suspicious': result['is_suspicious'],
                    'sql_log': sql_log,
                    'matched_patterns': result['matched_patterns'],
                    'suspicious_patterns': result['suspicious_patterns'],
                    'detection_methods': result['detection_methods']
                }
                
                # Handle incident report if submitted
                if request.POST.get('report_incident'):
                    description = request.POST.get('incident_description', '').strip()
                    affected_systems = request.POST.get('affected_systems', '').strip()
                    
                    if not description:
                        messages.error(request, 'Incident description is required when reporting an incident')
                        context['error'] = 'Incident description is required'
                        return render(request, 'sql_detection/detect.html', context)
                    
                    try:
                        # Create the incident report
                        incident_report = IncidentReport.objects.create(
                            report_type='SINGLE',
                            query=query,
                            total_score=result['total_score'],
                            severity=result['severity'],
                            is_suspicious=True,
                            description=description,
                            affected_systems=[s.strip() for s in affected_systems.split(',') if s.strip()],
                            status='NEW',
                            reported_by=request.user,
                            risk_level=3,  # Default medium risk
                            impact_assessment=description[:200] + '...' if len(description) > 200 else description,
                            created_at=timezone.now(),
                            updated_at=timezone.now(),
                            last_updated_by=request.user
                        )
                        
                        messages.success(request, 'Incident reported successfully!')
                        return redirect('sql_detection:incidents')
                    except Exception as e:
                        logging.error(f"Error creating incident report: {str(e)}")
                        messages.error(request, 'Failed to create incident report. Please try again.')
                        context['error'] = str(e)
                        return render(request, 'sql_detection/detect.html', context)
                
                return render(request, 'sql_detection/detect.html', context)
            except Exception as e:
                logging.error(f"Error in detection process: {str(e)}")
                messages.error(request, 'Error detecting SQL injection. Please try again.')
                return render(request, 'sql_detection/detect.html', {
                    'query': query,
                    'error': str(e)
                })
    
    return render(request, 'sql_detection/detect.html')

@login_required
def analyze(request):
    """Analyze a log file for SQL injection patterns."""
    if request.method == 'POST' and request.FILES.get('log_file'):
        try:
            log_file = request.FILES['log_file']
            content = log_file.read().decode('utf-8')
            detector = SQLInjectionDetector()
            
            # Process the log file
            suspicious_entries = []
            total_entries = 0
            suspicious_count = 0
            total_score = 0
            
            for line in content.splitlines():
                if line.strip():
                    total_entries += 1
                    result = detector.detect_sql_injection(line)
                    if result['is_suspicious']:
                        suspicious_count += 1
                        total_score += result['total_score']
                        suspicious_entries.append({
                            'query': line,
                            'total_score': result['total_score'],
                            'severity': result['severity']
                        })
            
            if total_entries > 0:
                average_score = total_score / suspicious_count if suspicious_count > 0 else 0
            else:
                average_score = 0
            
            # Save to database
            for entry in suspicious_entries:
                SQLInjectionLog.objects.create(
                    query=entry['query'],
                    total_score=entry['total_score'],
                    severity=entry['severity'],
                    is_suspicious=True,
                    detection_methods=['LOG_ANALYSIS'],
                    regex_score=0,
                    ml_score=0
                )
            
            return JsonResponse({
                'success': True,
                'total_entries': total_entries,
                'suspicious_entries': suspicious_count,
                'average_score': average_score,
                'suspicious_entries_list': suspicious_entries
            })
            
        except Exception as e:
            logging.error(f"Error analyzing log file: {str(e)}")
            return JsonResponse({'success': False, 'error': str(e)}, status=400)
    
    return JsonResponse({'success': False, 'error': 'No file uploaded'}, status=400)

@login_required
def report_incident(request):
    """Report a suspicious entry as an incident."""
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            query = data.get('query')
            status = data.get('status', 'NEW')
            
            if not query:
                return JsonResponse({
                    'success': False,
                    'error': 'Query is required'
                }, status=400)
            
            # Create incident report
            incident_report = IncidentReport.objects.create(
                report_type='SINGLE',
                query=query,
                status=status,
                reported_by=request.user,
                created_at=timezone.now(),
                updated_at=timezone.now(),
                last_updated_by=request.user
            )
            
            return JsonResponse({
                'success': True,
                'id': incident_report.id,
                'status': status
            })
            
        except Exception as e:
            logging.error(f"Error reporting incident: {str(e)}")
            return JsonResponse({
                'success': False,
                'error': str(e)
            }, status=400)

@login_required
def update_status(request):
    """Update the status of an incident report."""
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            report_id = data.get('report_id')
            status = data.get('status')
            assigned_to = data.get('assigned_to')
            mitigation_steps = data.get('mitigation_steps', '')
            prevention_measures = data.get('prevention_measures', '')
            
            if not report_id or not status:
                return JsonResponse({
                    'success': False,
                    'error': 'Report ID and status are required'
                }, status=400)
            
            # Update incident report status
            try:
                incident_report = IncidentReport.objects.get(id=report_id)
                incident_report.status = status
                incident_report.assigned_to_id = assigned_to
                incident_report.mitigation_steps = mitigation_steps
                incident_report.prevention_measures = prevention_measures
                incident_report.updated_at = timezone.now()
                incident_report.last_updated_by = request.user
                incident_report.save()
                
                return JsonResponse({
                    'success': True,
                    'status': status,
                    'assigned_to': assigned_to,
                    'mitigation_steps': mitigation_steps,
                    'prevention_measures': prevention_measures
                })
            except IncidentReport.DoesNotExist:
                return JsonResponse({
                    'success': False,
                    'error': 'Incident report not found'
                }, status=404)
            
        except Exception as e:
            logging.error(f"Error updating report status: {str(e)}")
            return JsonResponse({
                'success': False,
                'error': str(e)
            }, status=400)

@login_required
def get_incidents(request):
    """Get list of incidents."""
    incidents = IncidentReport.objects.all().order_by('-created_at')
    return render(request, 'sql_detection/incidents.html', {'incidents': incidents})
