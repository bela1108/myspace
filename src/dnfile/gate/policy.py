# -*- coding: utf-8 -*-
"""
Gate policies: named profiles plus an explicit allowlist.

Two built-in profiles are provided:

* 'dev'     - debug-build signals are expected; they are reported as
  allowed-by-profile instead of violations.
* 'release' - debug-build signals are confirmed violations unless an
  explicit allowlist entry covers the component.

Both profiles still report introduction sources and missing information,
so the *same evidence field* is handled differently only where the
policy actually differs.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from .evidence import AssemblyEvidence


@dataclass
class AllowRule:
    """An explicit allowlist entry.

    'name' matches the assembly name case-insensitively; 'version'
    (optional) pins the rule to one exact version string.  'reason' is
    mandatory so every suppressed violation stays explainable.
    """

    name: str
    reason: str
    version: Optional[str] = None

    def matches(self, evidence: AssemblyEvidence) -> bool:
        if evidence.name.lower() != self.name.lower():
            return False
        if self.version is not None and evidence.version != self.version:
            return False
        return True


@dataclass
class Policy:
    """A gate policy: a profile name, its semantics, and the allowlist."""

    profile: str
    debug_signals_are_violations: bool
    allow: List[AllowRule] = field(default_factory=list)

    def find_allow_rule(self, evidence: AssemblyEvidence) -> Optional[AllowRule]:
        for rule in self.allow:
            if rule.matches(evidence):
                return rule
        return None

    @classmethod
    def dev(cls, allow: Optional[List[AllowRule]] = None) -> "Policy":
        """Development output: debug components are normal."""
        return cls(
            profile="dev",
            debug_signals_are_violations=False,
            allow=allow or [],
        )

    @classmethod
    def release(cls, allow: Optional[List[AllowRule]] = None) -> "Policy":
        """Release output: debug components are violations unless allowed."""
        return cls(
            profile="release",
            debug_signals_are_violations=True,
            allow=allow or [],
        )

    @classmethod
    def for_profile(
        cls, profile: str, allow: Optional[List[AllowRule]] = None
    ) -> "Policy":
        if profile == "dev":
            return cls.dev(allow)
        if profile == "release":
            return cls.release(allow)
        raise ValueError("unknown policy profile: {!r}".format(profile))

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        profile = data.get("profile", "release")
        allow = [
            AllowRule(
                name=entry["name"],
                reason=entry["reason"],
                version=entry.get("version"),
            )
            for entry in data.get("allow", [])
        ]
        policy = cls.for_profile(profile, allow)
        if "debug_signals_are_violations" in data:
            policy.debug_signals_are_violations = bool(
                data["debug_signals_are_violations"]
            )
        return policy

    @classmethod
    def load(cls, path) -> "Policy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)
