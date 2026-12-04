# Generated migration for the multi-database approval fixture.

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("testapp", "0010_textpkmodel"),
    ]

    operations = [
        migrations.CreateModel(
            name="Approval",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("status", models.CharField(max_length=32)),
            ],
        ),
    ]
