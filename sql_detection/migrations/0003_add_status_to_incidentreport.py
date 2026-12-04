from django.db import migrations, models

class Migration(migrations.Migration):

    dependencies = [
        ('sql_detection', '0002_sqlinjectionlog_base_score_and_more'),
    ]

    operations = [
        migrations.AddField(
            model_name='incidentreport',
            name='status',
            field=models.CharField(
                max_length=20,
                choices=[
                    ('NEW', 'New'),
                    ('IN_PROGRESS', 'In Progress'),
                    ('RESOLVED', 'Resolved'),
                    ('FALSE_POSITIVE', 'False Positive'),
                    ('IGNORED', 'Ignored')
                ],
                default='NEW'
            ),
        ),
    ]
