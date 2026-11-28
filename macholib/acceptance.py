"""
Static acceptance for multi-architecture Mach-O binaries.

This module verifies the dylib references of every architecture slice
of a (possibly fat) Mach-O binary against an approved linkage matrix
and checks that the features expected to be available on each
architecture are actually backed by references in that slice.

Approvals are tracked per matrix entry, keyed independently, so that
modifying a single (weak) dependency only invalidates the approval of
that entry and leaves unrelated approvals -- such as the approval of
language resources -- intact.
"""

from __future__ import print_function

import fnmatch
import json
import sys

from macholib.MachO import MachO
from macholib.mach_o import (
    CPU_TYPE_NAMES,
    LC_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_PREBOUND_DYLIB,
    LC_REEXPORT_DYLIB,
)
from macholib.ptypes import sizeof

__all__ = [
    "LINKAGE_CATEGORIES",
    "Reference",
    "LinkageRule",
    "FeatureRule",
    "Policy",
    "ApprovalStore",
    "FeatureFinding",
    "AcceptanceReport",
    "iter_references",
    "accept",
]

LINKAGE_CATEGORIES = {
    LC_LOAD_DYLIB: "strong",
    LC_LOAD_WEAK_DYLIB: "weak",
    LC_REEXPORT_DYLIB: "reexport",
    LC_LOAD_UPWARD_DYLIB: "upward",
    LC_PREBOUND_DYLIB: "prebound",
}

_ANY = "*"


def _arch_name(cputype):
    """
    Normalize a Mach-O cputype to a lowercase architecture name
    such as x86_64 or arm64.
    """
    return CPU_TYPE_NAMES.get(cputype, "0x%x" % (cputype,)).lower()


class Reference(object):
    """
    A single dylib reference found in one architecture slice.
    """

    def __init__(self, arch, category, name):
        self.arch = arch
        self.category = category
        self.name = name

    @property
    def key(self):
        """
        Independent approval key for this reference.
        """
        return "linkage:%s:%s:%s" % (self.arch, self.category, self.name)

    def __repr__(self):
        return "<Reference arch=%r category=%r name=%r>" % (
            self.arch,
            self.category,
            self.name,
        )

    def __eq__(self, other):
        if not isinstance(other, Reference):
            return NotImplemented
        return (
            self.arch == other.arch
            and self.category == other.category
            and self.name == other.name
        )

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash((self.arch, self.category, self.name))


def iter_references(filename):
    """
    Yield every dylib Reference of every architecture slice
    of the Mach-O binary at *filename*.
    """
    for header in MachO(filename).headers:
        arch = _arch_name(header.header.cputype)
        for lc, cmd, data in header.commands:
            category = LINKAGE_CATEGORIES.get(lc.cmd)
            if category is None:
                continue
            offset = cmd.name - sizeof(lc.__class__) - sizeof(cmd.__class__)
            raw = data[offset : data.find(b"\x00", offset)]
            name = raw.decode(sys.getfilesystemencoding())
            yield Reference(arch, category, name)


class LinkageRule(object):
    """
    One approved entry of the linkage matrix: references of *category*
    whose install name matches *name* are approved on *arch*
    ("*" approves every architecture).
    """

    def __init__(self, arch, category, name):
        if category not in LINKAGE_CATEGORIES.values():
            raise ValueError("Unknown linkage category: %r" % (category,))
        self.arch = arch.lower()
        self.category = category
        self.name = name

    def matches(self, reference):
        if self.arch != _ANY and self.arch != reference.arch:
            return False
        if self.category != reference.category:
            return False
        return fnmatch.fnmatchcase(reference.name, self.name)

    @classmethod
    def from_dict(cls, info):
        return cls(info.get("arch", _ANY), info["category"], info["name"])

    def __repr__(self):
        return "<LinkageRule arch=%r category=%r name=%r>" % (
            self.arch,
            self.category,
            self.name,
        )


class FeatureRule(object):
    """
    Expected availability of a feature on an architecture.

    The feature is available on a slice when every pattern in
    *requires* matches a reference of that slice.  When *allow_weak*
    is false the references backing the feature must not be weak for
    the feature to be considered satisfied.
    """

    def __init__(self, name, arch, requires, allow_weak=False):
        self.name = name
        self.arch = arch.lower()
        self.requires = tuple(requires)
        self.allow_weak = allow_weak

    def key(self, arch):
        """
        Independent approval key for this feature on *arch*.
        """
        return "feature:%s:%s" % (arch, self.name)

    def matches_arch(self, arch):
        return self.arch == _ANY or self.arch == arch

    @classmethod
    def from_dict(cls, info):
        return cls(
            info["name"],
            info.get("arch", _ANY),
            info.get("requires", ()),
            bool(info.get("allow_weak", False)),
        )

    def __repr__(self):
        return "<FeatureRule name=%r arch=%r requires=%r allow_weak=%r>" % (
            self.name,
            self.arch,
            self.requires,
            self.allow_weak,
        )


class Policy(object):
    """
    The approved linkage matrix and expected feature availability.
    """

    def __init__(self, linkage=(), features=()):
        self.linkage = list(linkage)
        self.features = list(features)

    @classmethod
    def from_dict(cls, info):
        return cls(
            [LinkageRule.from_dict(item) for item in info.get("linkage", ())],
            [FeatureRule.from_dict(item) for item in info.get("features", ())],
        )

    @classmethod
    def load(cls, filename):
        with open(filename, "r") as fp:
            return cls.from_dict(json.load(fp))

    def is_approved(self, reference):
        """
        Is *reference* covered by the approved linkage matrix?
        """
        return any(rule.matches(reference) for rule in self.linkage)

    def features_for(self, arch):
        """
        Feature rules that apply to architecture *arch*.
        """
        return [rule for rule in self.features if rule.matches_arch(arch)]


class ApprovalStore(object):
    """
    Independently keyed sign-off records.

    Every approved reference and every approved feature is recorded
    under its own key, hence changing one entry never invalidates the
    approval of another.
    """

    def __init__(self, approved=()):
        self.approved = set(approved)

    def is_approved(self, key):
        return key in self.approved

    def approve(self, key):
        self.approved.add(key)

    def revoke(self, key):
        self.approved.discard(key)

    @classmethod
    def load(cls, filename):
        with open(filename, "r") as fp:
            info = json.load(fp)
        if isinstance(info, dict):
            info = info.get("approved", ())
        return cls(info)

    def save(self, filename):
        with open(filename, "w") as fp:
            json.dump({"approved": sorted(self.approved)}, fp, indent=2)
            fp.write("\n")


class FeatureFinding(object):
    """
    Result of checking one feature rule against one slice.
    """

    def __init__(self, rule, arch, available, weak, approved):
        self.rule = rule
        self.arch = arch
        self.available = available
        self.weak = weak
        self.approved = approved

    @property
    def satisfied(self):
        if not self.available:
            return False
        return self.rule.allow_weak or not self.weak

    def __repr__(self):
        return (
            "<FeatureFinding feature=%r arch=%r available=%r weak=%r"
            " approved=%r>"
            % (self.rule.name, self.arch, self.available, self.weak, self.approved)
        )


class AcceptanceReport(object):
    """
    Outcome of statically accepting one binary.
    """

    def __init__(self, filename):
        self.filename = filename
        self.references = []
        self.unapproved_references = []
        self.unsigned_references = []
        self.feature_findings = []
        self.unsigned_features = []
        self.violations = []

    @property
    def ok(self):
        return not self.violations

    def describe(self, fp=None):
        if fp is None:
            fp = sys.stdout
        print("%s:" % (self.filename,), file=fp)
        for reference in self.references:
            print(
                "    [%s] %s (%s)"
                % (reference.arch, reference.name, reference.category),
                file=fp,
            )
        for finding in self.feature_findings:
            if finding.available:
                status = "weak" if finding.weak else "available"
            else:
                status = "unavailable"
            print(
                "    feature %s on %s: %s"
                % (finding.rule.name, finding.arch, status),
                file=fp,
            )
        for violation in self.violations:
            print("    VIOLATION: %s" % (violation,), file=fp)
        print("    %s" % ("accepted" if self.ok else "rejected"), file=fp)


def _check_features(policy, approvals, references, report):
    by_arch = {}
    for reference in references:
        by_arch.setdefault(reference.arch, []).append(reference)

    for arch in sorted(by_arch):
        slice_refs = by_arch[arch]
        for rule in policy.features_for(arch):
            available = True
            backing = []
            for pattern in rule.requires:
                matched = [
                    ref for ref in slice_refs if fnmatch.fnmatchcase(ref.name, pattern)
                ]
                if not matched:
                    available = False
                backing.extend(matched)
            weak = any(ref.category == "weak" for ref in backing)
            approved = None
            if approvals is not None:
                approved = approvals.is_approved(rule.key(arch))
            finding = FeatureFinding(rule, arch, available, weak, approved)
            report.feature_findings.append(finding)

            if not available:
                report.violations.append(
                    "feature %r is not available on %s" % (rule.name, arch)
                )
            elif weak and not rule.allow_weak:
                report.violations.append(
                    "feature %r relies on a weak dependency on %s" % (rule.name, arch)
                )
            if approved is False:
                report.unsigned_features.append(finding)
                report.violations.append(
                    "feature %r on %s lacks sign-off" % (rule.name, arch)
                )


def accept(filename, policy, approvals=None):
    """
    Statically accept the Mach-O binary at *filename* against *policy*
    and, when given, the independently keyed *approvals*.

    Returns an AcceptanceReport.
    """
    report = AcceptanceReport(filename)
    references = list(iter_references(filename))
    report.references = references

    for reference in references:
        if not policy.is_approved(reference):
            report.unapproved_references.append(reference)
            report.violations.append(
                "unapproved %s reference to %s on %s"
                % (reference.category, reference.name, reference.arch)
            )
        elif approvals is not None and not approvals.is_approved(reference.key):
            report.unsigned_references.append(reference)
            report.violations.append(
                "%s reference to %s on %s lacks sign-off"
                % (reference.category, reference.name, reference.arch)
            )

    _check_features(policy, approvals, references, report)
    return report
