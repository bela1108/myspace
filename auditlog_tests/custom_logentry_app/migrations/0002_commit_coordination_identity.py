from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("custom_logentry_app", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="customlogentrymodel",
            name="actor_alias",
            field=models.CharField(
                blank=True,
                max_length=255,
                null=True,
                verbose_name="actor database alias",
            ),
        ),
        migrations.AddField(
            model_name="customlogentrymodel",
            name="actor_pk",
            field=models.CharField(
                blank=True,
                max_length=255,
                null=True,
                verbose_name="actor primary key",
            ),
        ),
        migrations.AddField(
            model_name="customlogentrymodel",
            name="coordination_key",
            field=models.UUIDField(
                blank=True,
                null=True,
                verbose_name="coordination key",
            ),
        ),
        migrations.AddField(
            model_name="customlogentrymodel",
            name="object_alias",
            field=models.CharField(
                default="default",
                max_length=255,
                verbose_name="object database alias",
            ),
        ),
        migrations.AlterField(
            model_name="customlogentrymodel",
            name="coordination_key",
            field=models.UUIDField(
                blank=True,
                null=True,
                unique=True,
                verbose_name="coordination key",
            ),
        ),
    ]
