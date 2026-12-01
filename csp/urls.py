"""URL patterns for the CSP compile/verify interface.

Include in a project URLconf, for example:

    path("csp/", include("csp.urls"))
"""

from django.urls import path

from csp.views import compile_csp_view, verify_csp_view

app_name = "csp"

urlpatterns = [
    path("compile/", compile_csp_view, name="compile"),
    path("verify/", verify_csp_view, name="verify"),
]
