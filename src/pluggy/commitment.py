"""Public entry point for the optional parameter-commitment interface.

Import the commitment types and auditor from this module, for example:

    from pluggy.commitment import (
        ParameterCommitmentAuditor,
        TransformDeclaration,
    )

The implementation lives in pluggy._commitment; this module is the stable
public namespace.  The same names are also exported from the top-level
pluggy package.
"""

from __future__ import annotations

from ._commitment import CommitmentRecorder
from ._commitment import CommitmentReport
from ._commitment import CommitmentTarget
from ._commitment import CommitmentView
from ._commitment import CommittedParameters
from ._commitment import infer_transform_kind
from ._commitment import ParameterChange
from ._commitment import ParameterCommitment
from ._commitment import ParameterCommitmentAuditor
from ._commitment import ParameterTrace
from ._commitment import ParameterView
from ._commitment import StageRecord
from ._commitment import TransformDeclaration
from ._commitment import TransformDeclarationSet
from ._commitment import TransformKind


__all__ = [
    "CommitmentReport",
    "CommitmentRecorder",
    "CommitmentTarget",
    "CommitmentView",
    "CommittedParameters",
    "ParameterChange",
    "ParameterCommitment",
    "ParameterCommitmentAuditor",
    "ParameterTrace",
    "ParameterView",
    "StageRecord",
    "TransformDeclaration",
    "TransformDeclarationSet",
    "TransformKind",
    "infer_transform_kind",
]
