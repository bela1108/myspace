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
    "HookCallError",
    "HookCaller",
    "HookImpl",
    "HookRelay",
    "HookimplMarker",
    "HookimplOpts",
    "HookspecMarker",
    "HookspecOpts",
    "PluggyTeardownRaisedWarning",
    "PluggyWarning",
    "PluginManager",
    "PluginValidationError",
    "Result",
    "__version__",
    "infer_transform_kind",
]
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
from ._hooks import HookCaller
from ._hooks import HookImpl
from ._hooks import HookimplMarker
from ._hooks import HookimplOpts
from ._hooks import HookRelay
from ._hooks import HookspecMarker
from ._hooks import HookspecOpts
from ._manager import PluginManager
from ._manager import PluginValidationError
from ._result import HookCallError
from ._result import Result
from ._warnings import PluggyTeardownRaisedWarning
from ._warnings import PluggyWarning


def __getattr__(name: str) -> str:
    if name == "__version__":
        from importlib.metadata import version

        return version("pluggy")

    raise AttributeError(f"module {__name__} has no attribute {name!r}")
