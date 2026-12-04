# Copyright (c) 2014 Rackspace
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
An implementation of semantics and validations described in RFC 3986.

See http://rfc3986.readthedocs.io/ for detailed documentation.

:copyright: (c) 2014 Rackspace
:license: Apache v2.0, see LICENSE for details
"""

from .api import IRIReference
from .api import URIReference
from .api import iri_reference
from .api import is_valid_uri
from .api import normalize_uri
from .api import uri_reference
from .api import urlparse
from .annotations import Actor
from .annotations import Annotation
from .annotations import AnnotationDecision
from .annotations import AnnotationError
from .annotations import AnnotationLedger
from .annotations import AnnotationNotFound
from .annotations import AnnotationRevocationDenied
from .annotations import AnnotationSource
from .annotations import AnnotatedReference
from .annotations import AnnotatedURIReference
from .annotations import ChainStep
from .annotations import Component
from .annotations import ComponentSemantics
from .annotations import COMPONENT_SEMANTICS
from .annotations import DEFAULT_REMOVAL_POLICY
from .annotations import PermissionEvent
from .annotations import PropagationResult
from .annotations import RemovalPolicy
from .annotations import ReviewChain
from .annotations import ReviewReport
from .annotations import Revocation
from .annotations import annotate
from .annotations import component_semantics
from .annotations import propagate_annotations
from .annotations import read_target_value
from .parseresult import ParseResult

__title__ = "rfc3986"
__author__ = "Ian Stapleton Cordasco"
__author_email__ = "graffatcolmingov@gmail.com"
__license__ = "Apache v2.0"
__copyright__ = "Copyright 2014 Rackspace; 2016 Ian Stapleton Cordasco"
__version__ = "2.0.0"

__all__ = (
    "ParseResult",
    "URIReference",
    "IRIReference",
    "Actor",
    "Annotation",
    "AnnotationDecision",
    "AnnotationError",
    "AnnotationLedger",
    "AnnotationNotFound",
    "AnnotationRevocationDenied",
    "AnnotationSource",
    "AnnotatedReference",
    "AnnotatedURIReference",
    "ChainStep",
    "Component",
    "ComponentSemantics",
    "COMPONENT_SEMANTICS",
    "DEFAULT_REMOVAL_POLICY",
    "PermissionEvent",
    "PropagationResult",
    "RemovalPolicy",
    "ReviewChain",
    "ReviewReport",
    "Revocation",
    "annotate",
    "component_semantics",
    "propagate_annotations",
    "read_target_value",
    "is_valid_uri",
    "normalize_uri",
    "uri_reference",
    "iri_reference",
    "urlparse",
    "__title__",
    "__author__",
    "__author_email__",
    "__license__",
    "__copyright__",
    "__version__",
)
