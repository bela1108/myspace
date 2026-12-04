from csp.constants import SELF

# Base settings used for the view-specific and inheritance pages. Page three
# swaps in an explicit script-src through override_settings.
SCRIPT_SOURCES = [SELF, "https://cdn.example.com/scripts/"]

CONTENT_SECURITY_POLICY = {
    "DIRECTIVES": {
        # No script-src here on purpose: pages one and two must explain either
        # a view directive or default-src inheritance.
        "default-src": SCRIPT_SOURCES,
    }
}

CONTENT_SECURITY_POLICY_WITH_SCRIPT_SRC = {
    "DIRECTIVES": {
        "default-src": SCRIPT_SOURCES,
        "script-src": SCRIPT_SOURCES,
    }
}

DATABASES = {}

DEFAULT_AUTO_FIELD = "django.db.models.AutoField"

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "csp",
]

SECRET_KEY = "local-offline-example-only"

USE_TZ = True
