import uuid

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("auditlog", "0017_add_actor_email"),
    ]

    operations = [
        migrations.AddField(
            model_name="logentry",
            name="actor_alias",
            field=models.CharField(
                blank=True,
                max_length=255,
                null=True,
                verbose_name="actor database alias",
            ),
        ),
        migrations.AddField(
            model_name="logentry",
            name="actor_pk",
            field=models.CharField(
                blank=True,
                max_length=255,
                null=True,
                verbose_name="actor primary key",
            ),
        ),
        migrations.AddField(
            model_name="logentry",
            name="coordination_key",
            field=models.UUIDField(
                blank=True,
                null=True,
                verbose_name="coordination key",
            ),
        ),
        migrations.AddField(
            model_name="logentry",
            name="object_alias",
            field=models.CharField(
                default="default",
                max_length=255,
                verbose_name="object database alias",
            ),
        ),
        migrations.AlterField(
            model_name="logentry",
            name="coordination_key",
            field=models.UUIDField(
                blank=True,
                null=True,
                unique=True,
                verbose_name="coordination key",
            ),
        ),
        migrations.CreateModel(
            name="AuditCommit",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("business_alias", models.CharField(max_length=255)),
                ("log_alias", models.CharField(max_length=255)),
                (
                    "status",
                    models.PositiveSmallIntegerField(
                        choices=[(0, "pending"), (1, "confirmed"), (2, "failed")],
                        db_index=True,
                        default=0,
                    ),
                ),
                ("attempts", models.PositiveIntegerField(default=0)),
                ("last_error", models.TextField(blank=True, default="")),
                ("content_type_app_label", models.CharField(max_length=100)),
                ("content_type_model", models.CharField(max_length=100)),
                ("object_pk", models.CharField(max_length=255)),
                (
                    "object_id",
                    models.BigIntegerField(blank=True, null=True),
                ),
                ("object_repr", models.TextField()),
                ("object_alias", models.CharField(max_length=255)),
                ("serialized_data", models.JSONField(blank=True, null=True)),
                (
                    "action",
                    models.PositiveSmallIntegerField(
                        choices=[
                            (0, "create"),
                            (1, "update"),
                            (2, "delete"),
                            (3, "access"),
                        ]
                    ),
                ),
                ("changes_text", models.TextField(blank=True)),
                ("changes", models.JSONField(blank=True, null=True)),
                (
                    "actor_pk",
                    models.CharField(blank=True, max_length=255, null=True),
                ),
                (
                    "actor_alias",
                    models.CharField(blank=True, max_length=255, null=True),
                ),
                (
                    "actor_email",
                    models.CharField(blank=True, max_length=254, null=True),
                ),
                ("cid", models.CharField(blank=True, max_length=255, null=True)),
                (
                    "remote_addr",
                    models.GenericIPAddressField(blank=True, null=True),
                ),
                (
                    "remote_port",
                    models.PositiveIntegerField(blank=True, null=True),
                ),
                ("additional_data", models.JSONField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True, db_index=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "verbose_name": "audit commit",
                "verbose_name_plural": "audit commits",
                "ordering": ["-created_at"],
            },
        ),
        migrations.AddIndex(
            model_name="auditcommit",
            index=models.Index(
                fields=["business_alias", "status"],
                name="auditlog_au_busines_4be5e1_idx",
            ),
        ),
        migrations.AddIndex(
            model_name="auditcommit",
            index=models.Index(
                fields=["object_alias", "object_pk"],
                name="auditlog_au_object__c266d6_idx",
            ),
        ),
    ]
