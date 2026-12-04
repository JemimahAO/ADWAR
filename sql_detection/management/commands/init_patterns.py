from django.core.management.base import BaseCommand
from django.contrib.auth.decorators import login_required
from sql_detection.models import SQLPattern

class Command(BaseCommand):
    help = 'Initialize SQL injection patterns in the database'

    def handle(self, *args, **options):
        # List of common SQL injection patterns with severity levels
        patterns = [
            # Basic SQL keywords
            {'pattern': r'\bselect\b', 'severity': 2, 'description': 'Basic SELECT statement', 'type': 'KEYWORD'},
            {'pattern': r'\bupdate\b', 'severity': 2, 'description': 'Basic UPDATE statement', 'type': 'KEYWORD'},
            {'pattern': r'\bdelete\b', 'severity': 3, 'description': 'Basic DELETE statement', 'type': 'KEYWORD'},
            {'pattern': r'\bdrop\b', 'severity': 4, 'description': 'DROP table/database', 'type': 'KEYWORD'},
            {'pattern': r'\btruncate\b', 'severity': 4, 'description': 'TRUNCATE table', 'type': 'KEYWORD'},
            
            # Injection patterns
            {'pattern': r'\bunion\b', 'severity': 3, 'description': 'UNION injection', 'type': 'SYNTAX'},
            {'pattern': r'\bexec\b', 'severity': 4, 'description': 'EXEC/EXECUTE injection', 'type': 'SYNTAX'},
            {'pattern': r'\bfrom\b', 'severity': 2, 'description': 'FROM clause', 'type': 'SYNTAX'},
            {'pattern': r'\bwhere\b', 'severity': 2, 'description': 'WHERE clause', 'type': 'SYNTAX'},
            {'pattern': r'\bgroup\b', 'severity': 2, 'description': 'GROUP BY clause', 'type': 'SYNTAX'},
            {'pattern': r'\border\b', 'severity': 2, 'description': 'ORDER BY clause', 'type': 'SYNTAX'},
            
            # Comment patterns
            {'pattern': r'\b--\b', 'severity': 3, 'description': 'Double dash comment', 'type': 'SYNTAX'},
            {'pattern': r'\b#\b', 'severity': 3, 'description': 'Hash comment', 'type': 'SYNTAX'},
            {'pattern': r'\b\/\*\b', 'severity': 3, 'description': 'Block comment start', 'type': 'SYNTAX'},
            {'pattern': r'\b\*\/\b', 'severity': 3, 'description': 'Block comment end', 'type': 'SYNTAX'},
            
            # Special characters
            {'pattern': r'\b\'\b', 'severity': 3, 'description': 'Single quote', 'type': 'SYNTAX'},
            {'pattern': r'\b\"\b', 'severity': 3, 'description': 'Double quote', 'type': 'SYNTAX'},
            {'pattern': r'\b\(\b', 'severity': 2, 'description': 'Opening parenthesis', 'type': 'SYNTAX'},
            {'pattern': r'\b\)\b', 'severity': 2, 'description': 'Closing parenthesis', 'type': 'SYNTAX'},
            {'pattern': r'\b;\b', 'severity': 3, 'description': 'Statement terminator', 'type': 'SYNTAX'},
            
            # Advanced patterns
            {'pattern': r'\bunion\s+all\b', 'severity': 4, 'description': 'UNION ALL injection', 'type': 'SYNTAX'},
            {'pattern': r'\bunion\s+distinct\b', 'severity': 4, 'description': 'UNION DISTINCT injection', 'type': 'SYNTAX'},
            {'pattern': r'\bselect\s+\*\b', 'severity': 3, 'description': 'SELECT * pattern', 'type': 'SYNTAX'},
            {'pattern': r'\bdrop\s+table\b', 'severity': 5, 'description': 'DROP TABLE statement', 'type': 'SYNTAX'},
            {'pattern': r'\btruncate\s+table\b', 'severity': 5, 'description': 'TRUNCATE TABLE statement', 'type': 'SYNTAX'},
        ]

        # Create patterns
        for pattern_data in patterns:
            pattern, created = SQLPattern.objects.get_or_create(
                pattern=pattern_data['pattern'],
                defaults={
                    'pattern_type': pattern_data['type'],
                    'severity': pattern_data['severity'],
                    'description': pattern_data['description'],
                    'is_active': True
                }
            )
            if created:
                self.stdout.write(self.style.SUCCESS(f'Created pattern: {pattern}'))
            else:
                self.stdout.write(self.style.WARNING(f'Pattern already exists: {pattern}'))

        self.stdout.write(self.style.SUCCESS('Successfully initialized SQL injection patterns'))
