"""Local Django admin and collectstatic fixture using SQLite and bundled assets."""
from pathlib import Path
import argparse
import json
import os
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

from django.conf import settings


def configure(root):
    settings.configure(
        SECRET_KEY="local-fixture-only",
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["127.0.0.1", "localhost"],
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": root / "fixture.db"}},
        INSTALLED_APPS=[
            "django.contrib.admin", "django.contrib.auth", "django.contrib.contenttypes",
            "django.contrib.sessions", "django.contrib.messages", "django.contrib.staticfiles",
        ],
        TEMPLATES=[{
            "BACKEND": "django.template.backends.django.DjangoTemplates",
            "APP_DIRS": True,
            "OPTIONS": {"context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]},
        }],
        MIDDLEWARE=[
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
            "django.contrib.messages.middleware.MessageMiddleware",
        ],
        STATIC_URL="/static/",
        STATIC_ROOT=root / "static",
        STATICFILES_DIRS=[root / "inputs"],
        STORAGES={
            "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
            "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.ManifestStaticFilesStorage"},
        },
        DEFAULT_AUTO_FIELD="django.db.models.AutoField",
        LANGUAGE_CODE="en-us",
        USE_TZ=True,
    )


def register_urls():
    from django.contrib import admin
    from django.contrib.contenttypes.models import ContentType
    from django.db import models
    from django.http import HttpResponse
    from django.template import engines
    from django.urls import path, re_path
    from django.utils import translation
    from django.views.i18n import JavaScriptCatalog
    from django.views.static import serve

    class LabSample(models.Model):
        title = models.CharField(max_length=100)

        class Meta:
            app_label = "contenttypes"
            verbose_name = "lab sample"

    class LabReference(models.Model):
        label = models.CharField(max_length=100)

        def __str__(self):
            return self.label

        class Meta:
            app_label = "contenttypes"

    class LabAnnotation(models.Model):
        parent = models.ForeignKey(LabSample, on_delete=models.CASCADE)
        reference = models.ForeignKey(LabReference, on_delete=models.CASCADE)

        class Meta:
            app_label = "contenttypes"

    class AnnotationInline(admin.TabularInline):
        model = LabAnnotation
        extra = 0
        autocomplete_fields = ["reference"]

    @admin.register(LabSample)
    class SampleAdmin(admin.ModelAdmin):
        def get_inlines(self, request, obj=None):
            return [AnnotationInline] if obj is not None else []

    @admin.register(LabReference)
    class ReferenceAdmin(admin.ModelAdmin):
        search_fields = ["label"]

    @admin.register(ContentType)
    class PlainAdmin(admin.ModelAdmin):
        pass

    def asset_view(request):
        template = engines["django"].from_string(
            '{% load static %}<!doctype html><title>Release</title>'
            '<script src="{% static "release/session.js" %}" defer></script>'
            '<link rel="stylesheet" href="{% static "release/screen.css" %}">'
            '<p id="headline">Release board</p>'
        )
        return HttpResponse(template.render({}, request))

    def catalog(request, locale):
        with translation.override(locale):
            return JavaScriptCatalog.as_view()(request)

    global urlpatterns
    urlpatterns = [
        path("admin/", admin.site.urls),
        path("release/", asset_view),
        path("catalog/", JavaScriptCatalog.as_view()),
        path("catalog/<str:locale>/", catalog),
        re_path(r"^static/(?P<path>.*)$", serve, {"document_root": settings.STATIC_ROOT}),
    ]
    return LabSample, LabReference, LabAnnotation


def prepare_input(root, release_case):
    inputs = root / "inputs" / "release"
    inputs.mkdir(parents=True)
    for target, source, content, comment in (
        ("session.js", "session.ts", "document.querySelector('#headline').dataset.ready='yes';\n", "//# sourceMappingURL=session.js.map"),
        ("screen.css", "screen.scss", "#headline{font-size:20px}\n", "/*# sourceMappingURL=screen.css.map */"),
    ):
        (inputs / target).write_text(content + comment + "\n")
        if release_case == "without-debug-maps":
            continue
        revision = " / debug revision B" if release_case == "map-only-change" else ""
        (inputs / (target + ".map")).write_text(json.dumps({
            "version": 3, "file": target, "sources": [source], "names": [],
            "sourcesContent": ["// Private synthetic symbolication marker" + revision + "\n" + content],
            "mappings": "AAAA",
        }))


def run(root, port, release_case):
    import django

    prepare_input(root, release_case)
    configure(root)
    django.setup()
    lab_models = register_urls()
    from django.contrib.auth import get_user_model
    from django.core.management import call_command
    from django.core.wsgi import get_wsgi_application
    from django.db import connection
    from django.test import Client

    call_command("migrate", verbosity=0, interactive=False)
    with connection.schema_editor() as schema:
        for model in lab_models:
            schema.create_model(model)
    sample, reference, _ = lab_models
    sample.objects.create(title="Specimen A")
    for label in ("ferrite-alpha", "ferrite-beta", "quartz"):
        reference.objects.create(label=label)

    user = get_user_model().objects.create_superuser("lab-staff", "", "fixture-password")
    client = Client()
    client.force_login(user)
    call_command("collectstatic", verbosity=0, interactive=False)

    with make_server("127.0.0.1", port, get_wsgi_application()) as server:
        cookies = client.cookies[settings.SESSION_COOKIE_NAME]
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}", "testSession": cookies.value, "build": str(settings.STATIC_ROOT)}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--release-case", choices=["published", "map-only-change", "without-debug-maps"], default="published")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="django-admin-browser-") as directory:
        os.umask(0o077)
        run(Path(directory), args.port, args.release_case)
