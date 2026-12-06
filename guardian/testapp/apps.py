from django.apps import AppConfig

from guardian.archive import register_archive_binding


class TestAppConfig(AppConfig):
    name = "guardian.testapp"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self):
        register_archive_binding(
            stub_model=self.get_model("ColdStorageExhibit"),
            live_model=self.get_model("Exhibit"),
            identity_field="number",
        )
        register_archive_binding(
            stub_model=self.get_model("ColdStorageGenericExhibit"),
            live_model=self.get_model("GenericExhibit"),
            identity_field="number",
        )
