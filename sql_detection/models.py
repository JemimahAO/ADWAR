from django.db import models
from django.core.validators import MinValueValidator, MaxValueValidator
from django.conf import settings
import os

# Model to store suspicious patterns
class SQLPattern(models.Model):
    PATTERN_TYPES = [
        ('REGEX', 'Regular Expression'),
        ('KEYWORD', 'SQL Keyword'),
        ('SYNTAX', 'SQL Syntax')
    ]
    
    pattern = models.CharField(max_length=255)
    pattern_type = models.CharField(max_length=10, choices=PATTERN_TYPES)
    severity = models.IntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(5)],
        help_text="Severity level (1-5, 5 being most severe)"
    )
    description = models.TextField()
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.pattern_type}: {self.pattern}"

# Model to store ML features
class SQLFeature(models.Model):
    FEATURE_TYPES = [
        ('CHAR', 'Character Frequency'),
        ('WORD', 'Word Frequency'),
        ('PATTERN', 'Pattern Match'),
        ('STRUCTURE', 'Query Structure')
    ]
    
    feature_name = models.CharField(max_length=50)
    feature_type = models.CharField(max_length=10, choices=FEATURE_TYPES)
    weight = models.FloatField(default=1.0)
    description = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.feature_type}: {self.feature_name}"

# Model to store SQL injection logs
class SQLInjectionLog(models.Model):
    SEVERITY_LEVELS = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High')
    ]

    DETECTION_METHODS = [
        ('REGEX', 'Regex Pattern Matching'),
        ('ML', 'Machine Learning'),
        ('BOTH', 'Both Methods')
    ]

    LOG_TYPES = [
        ('SINGLE', 'Single Query'),
        ('BATCH', 'Batch Analysis'),
        ('FILE', 'File Upload')
    ]
    
    query = models.TextField()
    log_type = models.CharField(max_length=10, choices=LOG_TYPES)
    regex_score = models.IntegerField(default=0)
    ml_score = models.FloatField(default=0.0)
    total_score = models.FloatField(default=0.0)
    base_score = models.FloatField(default=0.0)
    suspicious_patterns = models.JSONField(default=list)
    detection_methods = models.JSONField(default=list)
    severity = models.CharField(max_length=10)
    is_suspicious = models.BooleanField(default=False)
    log_file = models.FileField(upload_to='sql_logs/', null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Log {self.id}: {self.log_type} - {self.severity}"

    def delete(self, *args, **kwargs):
        # Delete associated log file if it exists (storage-agnostic)
        if self.log_file:
            try:
                self.log_file.delete(save=False)
            except Exception:
                pass
        super().delete(*args, **kwargs)

# Model to store reported incidents
class IncidentReport(models.Model):
    REPORT_TYPES = [
        ('SINGLE', 'Single Query'),
        ('LOG', 'Log Entry'),
        ('BATCH', 'Batch Analysis')
    ]
    
    STATUS_CHOICES = [
        ('NEW', 'New'),
        ('IN_PROGRESS', 'In Progress'),
        ('RESOLVED', 'Resolved'),
        ('FALSE_POSITIVE', 'False Positive'),
        ('IGNORED', 'Ignored')
    ]
    
    SEVERITY_LEVELS = [
        ('CRITICAL', 'Critical'),
        ('HIGH', 'High'),
        ('MEDIUM', 'Medium'),
        ('LOW', 'Low'),
        ('INFO', 'Informational')
    ]
    
    # Basic incident information
    report_type = models.CharField(max_length=10, choices=REPORT_TYPES)
    query = models.TextField()
    total_score = models.FloatField()
    severity = models.CharField(max_length=10, choices=SEVERITY_LEVELS)
    is_suspicious = models.BooleanField(default=True)
    description = models.TextField(blank=True)
    
    # Response tracking
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='NEW')
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='assigned_incidents'
    )
    response_time = models.DateTimeField(null=True, blank=True)
    resolution_time = models.DateTimeField(null=True, blank=True)
    
    # Additional context
    affected_systems = models.JSONField(default=list, blank=True)
    impact_assessment = models.TextField(blank=True)
    risk_level = models.IntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(5)],
        default=3,
        help_text="Risk level (1-5, 5 being highest)"
    )
    
    # Response actions
    mitigation_steps = models.TextField(blank=True)
    prevention_measures = models.TextField(blank=True)
    
    # Reporting information
    reported_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='reported_incidents'
    )
    
    # Audit fields
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    last_updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='updated_incidents'
    )
    
    def __str__(self):
        return f"Incident #{self.id}: {self.severity} - {self.status}"
    
    @property
    def response_time_minutes(self):
        if self.response_time and self.created_at:
            return int((self.response_time - self.created_at).total_seconds() / 60)
        return None
    
    @property
    def resolution_time_minutes(self):
        if self.resolution_time and self.response_time:
            return int((self.resolution_time - self.response_time).total_seconds() / 60)
        return None
    
    def update_status(self, new_status, user=None):
        """Update incident status with audit trail"""
        self.status = new_status
        self.last_updated_by = user
        if new_status == 'IN_PROGRESS':
            self.response_time = timezone.now()
        elif new_status == 'RESOLVED':
            self.resolution_time = timezone.now()
        self.save()

    def __str__(self):
        return f"Report {self.id}: {self.report_type} - {self.severity}"

    class Meta:
        ordering = ['-created_at']
