from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("custom_logentry_app", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="customlogentrymodel",
            name="transaction_id",
            field=models.UUIDField(
                blank=True,
                db_index=True,
                editable=False,
                null=True,
                verbose_name="transaction id",
            ),
        ),
        migrations.AddField(
            model_name="customlogentrymodel",
            name="transaction_savepoint",
            field=models.CharField(
                blank=True,
                db_index=True,
                default="",
                max_length=255,
                verbose_name="transaction savepoint",
            ),
        ),
        migrations.AddField(
            model_name="customlogentrymodel",
            name="transaction_depth",
            field=models.PositiveSmallIntegerField(
                default=0, verbose_name="transaction depth"
            ),
        ),
        migrations.AddField(
            model_name="customlogentrymodel",
            name="transaction_state",
            field=models.CharField(
                choices=[
                    ("pending", "pending"),
                    ("committed", "committed"),
                    ("rolled_back", "rolled back"),
                ],
                db_index=True,
                default="committed",
                max_length=16,
                verbose_name="transaction state",
            ),
        ),
    ]
