"""Compatibility entry point for the explicit fragment requirement registry.

The implementation lives in the csp.fragments module; this module re-exports
the public API under the fragment_registry name for discoverability.
"""

from csp.fragments import (
    CSPFragmentError as CSPFragmentError,
)
from csp.fragments import (
    DisputedSource as DisputedSource,
)
from csp.fragments import (
    FragmentCatalog as FragmentCatalog,
)
from csp.fragments import (
    FragmentCheckReport as FragmentCheckReport,
)
from csp.fragments import (
    FragmentConfigError as FragmentConfigError,
)
from csp.fragments import (
    FragmentPermissionDenied as FragmentPermissionDenied,
)
from csp.fragments import (
    FragmentPolicyConfig as FragmentPolicyConfig,
)
from csp.fragments import (
    FragmentRegistry as FragmentRegistry,
)
from csp.fragments import (
    FragmentRequirement as FragmentRequirement,
)
from csp.fragments import (
    FragmentRequirementRegistry as FragmentRequirementRegistry,
)
from csp.fragments import (
    coerce_sources as coerce_sources,
)
from csp.fragments import (
    evaluate_requirements as evaluate_requirements,
)
from csp.fragments import (
    format_diagnostics as format_diagnostics,
)
from csp.fragments import (
    fragment_catalog as fragment_catalog,
)
from csp.fragments import (
    get_fragment_registry as get_fragment_registry,
)
from csp.fragments import (
    load_fragment_policy as load_fragment_policy,
)
from csp.fragments import (
    normalize_allowed_sources as normalize_allowed_sources,
)
from csp.fragments import (
    register as register,
)
from csp.fragments import (
    register_fragment as register_fragment,
)
from csp.fragments import (
    register_fragment_requirement as register_fragment_requirement,
)
from csp.fragments import (
    source_is_approved as source_is_approved,
)

__all__ = [
    "CSPFragmentError",
    "DisputedSource",
    "FragmentCatalog",
    "FragmentCheckReport",
    "FragmentConfigError",
    "FragmentPermissionDenied",
    "FragmentPolicyConfig",
    "FragmentRegistry",
    "FragmentRequirementRegistry",
    "FragmentRequirement",
    "coerce_sources",
    "evaluate_requirements",
    "format_diagnostics",
    "fragment_catalog",
    "get_fragment_registry",
    "load_fragment_policy",
    "normalize_allowed_sources",
    "register_fragment",
    "register_fragment_requirement",
    "register",
    "source_is_approved",
]
