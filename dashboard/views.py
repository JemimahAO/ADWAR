from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from sql_detection.models import SQLInjectionLog, IncidentReport
from django.db.models import Count, Avg

@login_required
def index(request):
    # Get statistics
    total_entries = SQLInjectionLog.objects.count()
    suspicious_entries = SQLInjectionLog.objects.filter(is_suspicious=True).count()
    reported_entries = IncidentReport.objects.count()
    
    # Get severity distribution
    severity_counts = SQLInjectionLog.objects.values('severity').annotate(
        count=Count('id')
    ).order_by('severity')
    
    # Get average score
    average_score = SQLInjectionLog.objects.filter(is_suspicious=True).aggregate(
        avg_score=Avg('total_score')
    )['avg_score'] or 0
    
    # Get detection method distribution
    detection_methods = SQLInjectionLog.objects.filter(is_suspicious=True).values('detection_methods').annotate(
        count=Count('id')
    )
    # Get log type distribution
    log_type_counts = SQLInjectionLog.objects.values('log_type').annotate(
        count=Count('id')
    ).order_by('log_type')
    
    # Get detection method distribution
    detection_methods = SQLInjectionLog.objects.filter(is_suspicious=True).values_list('detection_methods', flat=True)
    all_methods = []
    for methods in detection_methods:
        if methods:
            all_methods.extend(methods)
    
    # Count occurrences of each method
    method_counts = {}
    for method in all_methods:
        method_counts[method] = method_counts.get(method, 0) + 1
    
    # Get incident status distribution
    status_counts = IncidentReport.objects.values('status').annotate(
        count=Count('id')
    ).order_by('status')
    
    # Prepare chart data for frontend
    severity_data = {
        'labels': [item['severity'] for item in severity_counts],
        'values': [item['count'] for item in severity_counts]
    }
    
    detection_data = {
        'labels': list(method_counts.keys()),
        'values': list(method_counts.values())
    }
    
    log_type_data = {
        'labels': [item['log_type'] for item in log_type_counts],
        'values': [item['count'] for item in log_type_counts]
    }
    
    status_data = {
        'labels': [item['status'] for item in status_counts],
        'values': [item['count'] for item in status_counts]
    }
    
    # Calculate additional metrics
    detection_rate = (suspicious_entries / total_entries * 100) if total_entries > 0 else 0
    avg_regex_score = SQLInjectionLog.objects.filter(is_suspicious=True).aggregate(
        avg_score=Avg('regex_score')
    )['avg_score'] or 0
    
    avg_ml_score = SQLInjectionLog.objects.filter(is_suspicious=True).aggregate(
        avg_score=Avg('ml_score')
    )['avg_score'] or 0
    
    # Get top suspicious patterns with more details
    top_patterns = SQLInjectionLog.objects.filter(is_suspicious=True).values('suspicious_patterns', 'severity', 'total_score')
    pattern_details = {}
    
    for entry in top_patterns:
        patterns = entry['suspicious_patterns']
        severity = entry['severity']
        score = entry['total_score']
        
        for pattern in patterns:
            if pattern not in pattern_details:
                pattern_details[pattern] = {
                    'count': 0,
                    'severities': [],
                    'scores': []
                }
            
            pattern_details[pattern]['count'] += 1
            pattern_details[pattern]['severities'].append(severity)
            pattern_details[pattern]['scores'].append(score)
    
    # Calculate average severity and score for each pattern
    for pattern, data in pattern_details.items():
        # Map severity strings to numeric values
        severity_map = {
            'LOW': 1,
            'MEDIUM': 2,
            'HIGH': 3
        }
        
        data['avg_severity'] = sum(
            [severity_map.get(s, 1) for s in data['severities']]
        ) / len(data['severities'])
        data['avg_score'] = sum(data['scores']) / len(data['scores'])
    
    # Sort patterns by count and get top 5
    sorted_patterns = sorted(
        pattern_details.items(),
        key=lambda x: x[1]['count'],
        reverse=True
    )[:5]
    
    # Prepare chart data
    top_patterns_data = {
        'labels': [pattern for pattern, _ in sorted_patterns],
        'values': [data['count'] for _, data in sorted_patterns],
        'avg_severities': [data['avg_severity'] for _, data in sorted_patterns],
        'avg_scores': [data['avg_score'] for _, data in sorted_patterns]
    }
    
    context = {
        'total_entries': total_entries,
        'suspicious_entries': suspicious_entries,
        'reported_entries': reported_entries,
        'average_score': average_score,
        'detection_rate': detection_rate,
        'avg_regex_score': avg_regex_score,
        'avg_ml_score': avg_ml_score,
        'severity_data': severity_data,
        'detection_data': detection_data,
        'log_type_data': log_type_data,
        'status_data': status_data,
        'top_patterns_data': top_patterns_data
    }
    
    return render(request, 'dashboard/index.html', context)
