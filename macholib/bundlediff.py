"""Forensic comparison of Mach-O dependency graphs across bundle roots.

Two builds of the same application normally live in different directories.
An unmodified graph comparison therefore reports every absolute path as
removed and then added, which hides the content changes a reviewer actually
cares about.  This module captures dependency graphs with identities scoped
to the package root (for example ``Contents/Frameworks/libA.dylib``) and
compares those identities instead.

The comparison keeps three distinct classes of evidence:

* retained nodes and edges, including nodes that only moved with the root;
* true additions, meaning nodes or edges that are not explained by a root
  relocation and are not shadowed by an unresolved edge on the other side;
* unresolved edges, where the load command does not contain enough evidence
  to decide which package-relative node it refers to.

Unresolved edges are never counted as additions or removals.  This matters
for forensic use: "could not resolve" is not the same observation as
"the dependency was added".
"""

from __future__ import print_function

import argparse
import json
import os
import sys
from collections import deque

from macholib.MachO import MachO
from macholib.mach_o import LC_RPATH, load_command
from macholib.ptypes import sizeof
from macholib.util import is_platform_file

__all__ = [
    "BundleDiff",
    "DependencyEdge",
    "DependencyNode",
    "DependencySnapshot",
    "UnresolvedEdge",
    "bundle_identity",
    "capture_bundle",
    "capture_package",
    "compare",
    "compare_bundles",
    "compare_packages",
    "compare_snapshots",
    "package_identity",
    "root_relative_identity",
]


def _canonical_path(path):
    if path is None:
        return None
    return os.path.realpath(os.path.abspath(os.path.expanduser(path)))


def _posix_path(path):
    return path.replace(os.sep, "/")


def _relative_to_root(path, root):
    try:
        rel = os.path.relpath(path, root)
    except ValueError:
        return None
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        return None
    return rel


def package_identity(path, package_root):
    """Return a stable identity for *path* relative to *package_root*.

    Paths inside the package become POSIX relative paths without the bundle
    directory name.  This is what makes ``/build/one/App.app`` and
    ``/build/two/App.app`` comparable.  Paths outside the package keep an
    absolute identity so that system libraries are not confused with files
    that happen to share a suffix inside the bundle.

    Both paths are canonicalised (absolute path and symlinks) before the
    comparison.  In particular, a framework loaded through
    ``Versions/Current`` has the same identity as the same framework loaded
    through its concrete ``Versions/A`` directory.
    """

    root = _canonical_path(package_root)
    if not os.path.isabs(path):
        path = os.path.join(root, path)
    absolute = _canonical_path(path)
    rel = _relative_to_root(absolute, root)
    if rel is None:
        return _posix_path(absolute)
    if rel == os.curdir:
        return "."
    return _posix_path(rel)


bundle_identity = package_identity
root_relative_identity = package_identity


def _identity_from_argument(value, root):
    if os.path.isabs(value):
        return package_identity(value, root)
    return _posix_path(value)


def _node_kind(identity, exists):
    if not exists:
        return "missing"
    if os.path.isabs(identity):
        return "external"
    return "package"


class DependencyNode(object):
    """A node observed in one dependency graph."""

    def __init__(self, identity, path=None, exists=True, kind=None):
        self.identity = identity
        self.paths = []
        self.exists = exists
        if path is not None:
            self.add_path(path)
        self.kind = kind or _node_kind(identity, exists)
        self.evidence = []

    def add_path(self, path):
        path = _canonical_path(path)
        if path not in self.paths:
            self.paths.append(path)
        if os.path.exists(path):
            self.exists = True
        self.kind = _node_kind(self.identity, self.exists)

    def add_evidence(self, item):
        if item not in self.evidence:
            self.evidence.append(item)

    def to_dict(self):
        return {
            "identity": self.identity,
            "paths": sorted(self.paths),
            "exists": self.exists,
            "kind": self.kind,
            "evidence": list(self.evidence),
        }

    def __repr__(self):
        return "<%s identity=%r exists=%r>" % (
            type(self).__name__,
            self.identity,
            self.exists,
        )


class DependencyEdge(object):
    """A resolved dependency edge between two stable node identities."""

    def __init__(
        self,
        source,
        target,
        command="load_dylib",
        raw_reference=None,
        reference_kind="load-command",
        resolved_path=None,
        candidates=(),
    ):
        self.source = source
        self.target = target
        self.command = command
        self.raw_references = []
        if raw_reference is not None:
            self.add_raw_reference(raw_reference)
        self.reference_kind = reference_kind
        self.resolved_path = (
            _canonical_path(resolved_path) if resolved_path is not None else None
        )
        self.candidates = []
        for candidate in candidates:
            self.add_candidate(candidate)
        self.evidence = []

    @property
    def key(self):
        return (self.source, self.target, self.command)

    def add_raw_reference(self, raw_reference):
        if raw_reference not in self.raw_references:
            self.raw_references.append(raw_reference)

    def add_candidate(self, candidate):
        candidate = _canonical_path(candidate)
        if candidate not in self.candidates:
            self.candidates.append(candidate)

    def add_evidence(self, item):
        if item not in self.evidence:
            self.evidence.append(item)

    def to_dict(self):
        return {
            "source": self.source,
            "target": self.target,
            "command": self.command,
            "raw_references": sorted(self.raw_references),
            "reference_kind": self.reference_kind,
            "resolved_path": self.resolved_path,
            "candidates": sorted(self.candidates),
            "evidence": list(self.evidence),
        }

    def __repr__(self):
        return "<%s %r -> %r [%s]>" % (
            type(self).__name__,
            self.source,
            self.target,
            self.command,
        )


class UnresolvedEdge(object):
    """A load command for which no stable target identity could be proven."""

    def __init__(
        self,
        source,
        raw_reference,
        command="load_dylib",
        reason="unresolved",
        reference_kind=None,
        candidates=(),
    ):
        self.source = source
        self.raw_reference = raw_reference
        self.command = command
        self.reason = reason
        self.reference_kind = reference_kind
        self.candidates = []
        for candidate in candidates:
            candidate = _canonical_path(candidate)
            if candidate not in self.candidates:
                self.candidates.append(candidate)
        self.evidence = []

    @property
    def signature(self):
        return (self.source, self.command, self.raw_reference)

    def to_dict(self):
        return {
            "source": self.source,
            "raw_reference": self.raw_reference,
            "command": self.command,
            "reason": self.reason,
            "reference_kind": self.reference_kind,
            "candidates": sorted(self.candidates),
            "evidence": list(self.evidence),
        }

    def __repr__(self):
        return "<%s %r -> %r [%s] %s>" % (
            type(self).__name__,
            self.source,
            self.raw_reference,
            self.command,
            self.reason,
        )


class DependencySnapshot(object):
    """Dependency graph captured from one package root."""

    def __init__(self, root, executable=None):
        self.root = _canonical_path(root)
        self.executable = (
            _canonical_path(executable) if executable is not None else None
        )
        self.nodes = {}
        self.edges = {}
        self.unresolved_edges = []
        self.gaps = []

    def identity(self, path):
        return package_identity(path, self.root)

    def add_node(self, path, exists=None, evidence=None):
        identity = self.identity(path)
        node = self.nodes.get(identity)
        if node is None:
            if exists is None:
                exists = os.path.exists(_canonical_path(path))
            node = DependencyNode(identity, path=path, exists=exists)
            self.nodes[identity] = node
        else:
            node.add_path(path)
            if exists:
                node.exists = True
                node.kind = _node_kind(identity, True)
        if evidence is not None:
            node.add_evidence(evidence)
        return node

    def add_edge(
        self,
        source,
        raw_reference,
        target=None,
        target_path=None,
        command="load_dylib",
        reference_kind="load-command",
        candidates=(),
        evidence=None,
    ):
        source = _identity_from_argument(source, self.root)
        if target is not None:
            target = _identity_from_argument(target, self.root)
        elif target_path is not None:
            target = self.identity(target_path)
        else:
            raise ValueError("a resolved edge needs target or target_path")
        edge = DependencyEdge(
            source,
            target,
            command=command,
            raw_reference=raw_reference,
            reference_kind=reference_kind,
            resolved_path=target_path,
            candidates=candidates,
        )
        existing = self.edges.get(edge.key)
        if existing is None:
            self.edges[edge.key] = edge
            existing = edge
        else:
            existing.add_raw_reference(raw_reference)
            for candidate in candidates:
                existing.add_candidate(candidate)
        if evidence is not None:
            existing.add_evidence(evidence)
        return existing

    def add_unresolved_edge(
        self,
        source,
        raw_reference,
        command="load_dylib",
        reason="unresolved",
        reference_kind=None,
        candidates=(),
        evidence=None,
    ):
        source = _identity_from_argument(source, self.root)
        edge = UnresolvedEdge(
            source,
            raw_reference,
            command=command,
            reason=reason,
            reference_kind=reference_kind,
            candidates=candidates,
        )
        if evidence is not None:
            edge.evidence.append(evidence)
        for existing in self.unresolved_edges:
            if existing.signature == edge.signature:
                for candidate in edge.candidates:
                    if candidate not in existing.candidates:
                        existing.candidates.append(candidate)
                if evidence is not None and evidence not in existing.evidence:
                    existing.evidence.append(evidence)
                return existing
        self.unresolved_edges.append(edge)
        return edge

    def add_gap(self, stage, path, reason, message="", material=None):
        if material is None:
            material = reason in (
                "unreadable-binary",
                "bad-load-command",
                "node-limit",
                "not-a-mach-o",
            )
        gap = {
            "stage": stage,
            "path": _canonical_path(path),
            "reason": reason,
            "message": str(message),
            "material": bool(material),
        }
        if gap not in self.gaps:
            self.gaps.append(gap)
        return gap

    def to_dict(self):
        return {
            "root": self.root,
            "executable": self.executable,
            "nodes": [self.nodes[key].to_dict() for key in sorted(self.nodes)],
            "edges": [self.edges[key].to_dict() for key in sorted(self.edges)],
            "unresolved_edges": [edge.to_dict() for edge in self.unresolved_edges],
            "gaps": list(self.gaps),
        }


def _find_executable(root, executable=None):
    root = _canonical_path(root)
    if not os.path.isdir(root):
        raise ValueError("%r is not a package directory" % (root,))
    if executable is not None:
        if not os.path.isabs(executable):
            executable = os.path.join(root, executable)
        executable = _canonical_path(executable)
        if not os.path.isfile(executable):
            raise ValueError("executable %r does not exist" % (executable,))
        return executable

    name = os.path.basename(root.rstrip(os.sep))
    if name.endswith(".app"):
        name = name[: -len(".app")]
    candidate = os.path.join(root, "Contents", "MacOS", name)
    if os.path.isfile(candidate):
        return _canonical_path(candidate)

    macos_dir = os.path.join(root, "Contents", "MacOS")
    if os.path.isdir(macos_dir):
        for filename in sorted(os.listdir(macos_dir)):
            candidate = os.path.join(macos_dir, filename)
            try:
                is_macho = is_platform_file(candidate)
            except (IOError, OSError):
                is_macho = False
            if is_macho:
                return _canonical_path(candidate)

    raise ValueError("cannot locate the main executable under %r" % (root,))


def _read_rpaths(header):
    rpaths = []
    for load_cmd, command, data in header.commands:
        if load_cmd.cmd != LC_RPATH:
            continue
        offset = command.path - sizeof(command.__class__) - sizeof(load_command)
        if offset < 0:
            continue
        end = data.find(b"\x00", offset)
        if end < 0:
            end = len(data)
        try:
            value = data[offset:end].decode(sys.getfilesystemencoding())
        except UnicodeDecodeError:
            continue
        if value and value not in rpaths:
            rpaths.append(value)
    return rpaths


def _expanded_rpaths(rpaths, loader_path, executable_path):
    expanded_rpaths = []
    for rpath in rpaths:
        expanded, reason = _expand_runtime_path(rpath, loader_path, executable_path)
        if reason is not None:
            continue
        expanded = _canonical_path(expanded)
        if expanded not in expanded_rpaths:
            expanded_rpaths.append(expanded)
    return expanded_rpaths


def _expand_runtime_path(value, loader_path, executable_path):
    if value == "@loader_path":
        if loader_path is None:
            return None, "no-loader-path"
        return loader_path, None
    if value.startswith("@loader_path/"):
        if loader_path is None:
            return None, "no-loader-path"
        return os.path.join(loader_path, value[len("@loader_path/") :]), None
    if value.startswith("@loader_path"):
        return None, "malformed-reference"
    if value == "@executable_path":
        if executable_path is None:
            return None, "no-executable-path"
        return executable_path, None
    if value.startswith("@executable_path/"):
        if executable_path is None:
            return None, "no-executable-path"
        return (
            os.path.join(
                os.path.dirname(executable_path),
                value[len("@executable_path/") :],
            ),
            None,
        )
    if value.startswith("@executable_path"):
        return None, "malformed-reference"
    if os.path.isabs(value):
        return value, None
    if loader_path is not None:
        return os.path.join(loader_path, value), None
    return None, "relative-without-loader"


def _reference_kind(raw_reference):
    if raw_reference.startswith("@rpath"):
        return "rpath"
    if raw_reference.startswith("@loader_path"):
        return "loader-relative"
    if raw_reference.startswith("@executable_path"):
        return "executable-relative"
    if os.path.isabs(raw_reference):
        return "absolute"
    return "relative"


def _resolve_reference(raw_reference, loader_path, executable_path, rpaths):
    kind = _reference_kind(raw_reference)
    if not raw_reference:
        return None, kind, [], "empty-reference"

    if kind == "rpath":
        if not raw_reference.startswith("@rpath/"):
            return None, kind, [], "malformed-reference"
        tail = raw_reference[len("@rpath/") :]
        candidates = []
        for rpath in rpaths:
            expanded, reason = _expand_runtime_path(rpath, loader_path, executable_path)
            if reason is not None:
                continue
            candidates.append(_canonical_path(os.path.join(expanded, tail)))
        candidates = sorted(set(candidates))
        existing = [path for path in candidates if os.path.isfile(path)]
        if len(existing) == 1:
            return _canonical_path(existing[0]), kind, candidates, None
        if len(existing) > 1:
            return None, kind, candidates, "ambiguous-rpath"
        if len(candidates) == 1:
            return candidates[0], kind, candidates, None
        if not candidates:
            return None, kind, candidates, "no-rpath"
        return None, kind, candidates, "unresolved-rpath"

    expanded, reason = _expand_runtime_path(raw_reference, loader_path, executable_path)
    if reason is not None:
        return None, kind, [], reason
    return _canonical_path(expanded), kind, [expanded], None


def _inside_package(path, root):
    return _relative_to_root(_canonical_path(path), root) is not None


def capture_bundle(
    root,
    executable=None,
    extra_rpaths=(),
    follow_external=False,
    max_nodes=10000,
):
    """Traverse *root* and capture its dependency graph.

    Node identities are package-relative.  By default dependencies outside
    the package are recorded but not traversed further, keeping the snapshot
    scoped to the package under examination.
    """

    root = _canonical_path(root)
    executable = _find_executable(root, executable)
    extra_rpaths = [
        rpath if rpath.startswith("@") else _canonical_path(rpath)
        for rpath in extra_rpaths
    ]
    snapshot = DependencySnapshot(root, executable=executable)
    snapshot.add_node(executable, evidence="main executable")

    queue = deque([executable])
    scanned = set()
    main_rpaths = []
    while queue:
        path = _canonical_path(queue.popleft())
        if path in scanned:
            continue
        if len(scanned) >= max_nodes:
            snapshot.add_gap(
                "capture", path, "node-limit", "max_nodes=%d" % (max_nodes,)
            )
            break
        scanned.add(path)

        exists = os.path.isfile(path)
        snapshot.add_node(path, exists=exists)
        if not exists:
            snapshot.add_gap(
                "capture",
                path,
                "missing-target",
                material=_inside_package(path, root),
            )
            continue
        if not _inside_package(path, root) and not follow_external:
            continue

        try:
            image = MachO(path, allow_unknown_load_commands=True)
        except Exception as error:
            snapshot.add_gap("parse", path, "unreadable-binary", error)
            continue

        source = snapshot.identity(path)
        loader_path = os.path.dirname(path)
        for header in image.headers:
            header_rpaths = list(_read_rpaths(header))
            if path == executable and not main_rpaths:
                main_rpaths = _expanded_rpaths(header_rpaths, loader_path, executable)
            rpaths = header_rpaths + main_rpaths + list(extra_rpaths)
            try:
                relocatables = list(header.walkRelocatables())
            except Exception as error:
                snapshot.add_gap("parse", path, "bad-load-command", error)
                continue
            for _index, command, raw_reference in relocatables:
                resolved, kind, candidates, reason = _resolve_reference(
                    raw_reference, loader_path, executable, rpaths
                )
                if reason is not None:
                    snapshot.add_unresolved_edge(
                        source,
                        raw_reference,
                        command=command,
                        reason=reason,
                        reference_kind=kind,
                        candidates=candidates,
                        evidence="load command in %s" % (path,),
                    )
                    continue

                target_exists = os.path.isfile(resolved)
                snapshot.add_edge(
                    source,
                    raw_reference,
                    target_path=resolved,
                    command=command,
                    reference_kind=kind,
                    candidates=candidates,
                    evidence="load command in %s" % (path,),
                )
                snapshot.add_node(
                    resolved,
                    exists=target_exists,
                    evidence="referenced by %s" % (source,),
                )
                if not target_exists:
                    snapshot.add_gap(
                        "capture",
                        resolved,
                        "missing-target",
                        material=_inside_package(resolved, root),
                    )
                    continue
                if not _inside_package(resolved, root) and not follow_external:
                    continue
                try:
                    is_macho = is_platform_file(resolved)
                except (IOError, OSError) as error:
                    snapshot.add_gap("parse", resolved, "unreadable-binary", error)
                    continue
                if is_macho:
                    queue.append(resolved)
                else:
                    snapshot.add_gap(
                        "capture", resolved, "not-a-mach-o", "dependency is not Mach-O"
                    )
    return snapshot


def _edge_dict(edge):
    return edge.to_dict()


class BundleDiff(object):
    """Comparison of two :class:`DependencySnapshot` objects."""

    def __init__(self, base, target):
        self.base = base
        self.target = target
        self.root_changed = base.root != target.root

        base_nodes = set(base.nodes)
        target_nodes = set(target.nodes)
        retained_node_ids = sorted(base_nodes & target_nodes)
        target_only_nodes = sorted(target_nodes - base_nodes)
        base_only_nodes = sorted(base_nodes - target_nodes)

        base_edges = dict(base.edges)
        target_edges = dict(target.edges)
        retained_edge_keys = sorted(set(base_edges) & set(target_edges))
        target_only_edge_keys = set(target_edges) - set(base_edges)
        base_only_edge_keys = set(base_edges) - set(target_edges)

        base_unresolved = {edge.signature: edge for edge in base.unresolved_edges}
        target_unresolved = {edge.signature: edge for edge in target.unresolved_edges}

        self.unresolved_edges = []
        self._ambiguous_added = set()
        self._ambiguous_removed = set()
        for signature in sorted(set(base_unresolved) | set(target_unresolved)):
            before = base_unresolved.get(signature)
            after = target_unresolved.get(signature)
            if before is not None and after is not None:
                entry = before.to_dict()
                entry["side"] = "both"
                entry["target_reason"] = after.reason
                self.unresolved_edges.append(entry)
                continue
            if before is not None:
                match = self._matching_edge(signature, target_edges)
                if match is not None:
                    self._ambiguous_added.add(match)
                    entry = before.to_dict()
                    entry["side"] = "base"
                    entry["comparison_reason"] = "base-unresolved-target-resolved"
                    entry["resolved_target"] = target_edges[match].target
                    self.unresolved_edges.append(entry)
                else:
                    entry = before.to_dict()
                    entry["side"] = "base"
                    self.unresolved_edges.append(entry)
                continue

            match = self._matching_edge(signature, base_edges)
            if match is not None:
                self._ambiguous_removed.add(match)
                entry = after.to_dict()
                entry["side"] = "target"
                entry["comparison_reason"] = "base-resolved-target-unresolved"
                entry["resolved_source"] = base_edges[match].target
                self.unresolved_edges.append(entry)
            else:
                entry = after.to_dict()
                entry["side"] = "target"
                self.unresolved_edges.append(entry)

        added_edge_keys = sorted(target_only_edge_keys - self._ambiguous_added)
        removed_edge_keys = sorted(base_only_edge_keys - self._ambiguous_removed)

        self.retained_nodes = [base.nodes[identity] for identity in retained_node_ids]
        self.retained_edges = [
            (base.edges[key], target.edges[key]) for key in retained_edge_keys
        ]
        self.added_edges = [target.edges[key] for key in added_edge_keys]
        self.removed_edges = [base.edges[key] for key in removed_edge_keys]

        ambiguous_targets = set()
        for key in self._ambiguous_added:
            ambiguous_targets.add(target.edges[key].target)
        ambiguous_sources = set()
        for key in self._ambiguous_removed:
            ambiguous_sources.add(base.edges[key].target)

        ensured_targets = set()
        for key, edge in target_edges.items():
            if key not in self._ambiguous_added:
                ensured_targets.add(edge.target)
        ensured_sources = set()
        for key, edge in base_edges.items():
            if key not in self._ambiguous_removed:
                ensured_sources.add(edge.target)

        self.added_nodes = []
        self.removed_nodes = []
        self.uncertain_nodes = []
        for identity in target_only_nodes:
            if identity in ambiguous_targets and identity not in ensured_targets:
                self.uncertain_nodes.append(
                    {
                        "identity": identity,
                        "side": "target",
                        "reason": "only-reachable-through-unresolved-edge",
                    }
                )
            else:
                self.added_nodes.append(target.nodes[identity])
        for identity in base_only_nodes:
            if identity in ambiguous_sources and identity not in ensured_sources:
                self.uncertain_nodes.append(
                    {
                        "identity": identity,
                        "side": "base",
                        "reason": "only-reachable-through-unresolved-edge",
                    }
                )
            else:
                self.removed_nodes.append(base.nodes[identity])

        self.relocated_nodes = []
        for identity in retained_node_ids:
            before = base.nodes[identity]
            after = target.nodes[identity]
            if set(before.paths) != set(after.paths):
                self.relocated_nodes.append(
                    {
                        "identity": identity,
                        "before": sorted(before.paths),
                        "after": sorted(after.paths),
                    }
                )

        self.changed_references = []
        for key in retained_edge_keys:
            before = base.edges[key]
            after = target.edges[key]
            before_refs = sorted(before.raw_references)
            after_refs = sorted(after.raw_references)
            if before_refs != after_refs:
                self.changed_references.append(
                    {
                        "source": before.source,
                        "target": before.target,
                        "command": before.command,
                        "before": before_refs,
                        "after": after_refs,
                    }
                )

        self.gaps = []
        for gap in base.gaps:
            item = dict(gap)
            item["side"] = "base"
            self.gaps.append(item)
        for gap in target.gaps:
            item = dict(gap)
            item["side"] = "target"
            self.gaps.append(item)

        self.content_changed = bool(
            self.added_nodes
            or self.removed_nodes
            or self.added_edges
            or self.removed_edges
        )
        self.inconclusive = bool(
            self.unresolved_edges
            or self.uncertain_nodes
            or any(gap.get("material") for gap in self.gaps)
        )
        if self.content_changed:
            self.verdict = "changed"
        elif self.inconclusive:
            self.verdict = "inconclusive"
        elif self.root_changed:
            self.verdict = "root-relocated"
        else:
            self.verdict = "identical"

    @staticmethod
    def _matching_edge(signature, edges):
        source, command, raw_reference = signature
        for key, edge in edges.items():
            if (
                edge.source == source
                and edge.command == command
                and raw_reference in edge.raw_references
            ):
                return key
        return None

    @property
    def truly_added_nodes(self):
        return self.added_nodes

    @property
    def truly_added_edges(self):
        return self.added_edges

    def summary(self):
        return {
            "root_changed": self.root_changed,
            "content_changed": self.content_changed,
            "retained_nodes": len(self.retained_nodes),
            "truly_added_nodes": len(self.added_nodes),
            "removed_nodes": len(self.removed_nodes),
            "uncertain_nodes": len(self.uncertain_nodes),
            "retained_edges": len(self.retained_edges),
            "truly_added_edges": len(self.added_edges),
            "removed_edges": len(self.removed_edges),
            "unresolved_edges": len(self.unresolved_edges),
            "relocated_nodes": len(self.relocated_nodes),
            "evidence_gaps": len(self.gaps),
            "inconclusive": self.inconclusive,
            "verdict": self.verdict,
        }

    def to_dict(self):
        return {
            "base_root": self.base.root,
            "target_root": self.target.root,
            "base_executable": self.base.executable,
            "target_executable": self.target.executable,
            "root_change": {
                "changed": self.root_changed,
                "relocated_nodes": self.relocated_nodes,
                "changed_references": self.changed_references,
            },
            "change_levels": {
                "package-root": self.root_changed,
                "dependency-graph": self.content_changed,
            },
            "retained": {
                "nodes": [node.to_dict() for node in self.retained_nodes],
                "edges": [
                    {
                        "source": before.source,
                        "target": before.target,
                        "command": before.command,
                        "before_references": sorted(before.raw_references),
                        "after_references": sorted(after.raw_references),
                    }
                    for before, after in self.retained_edges
                ],
            },
            "truly_added": {
                "nodes": [node.to_dict() for node in self.added_nodes],
                "edges": [_edge_dict(edge) for edge in self.added_edges],
            },
            "removed": {
                "nodes": [node.to_dict() for node in self.removed_nodes],
                "edges": [_edge_dict(edge) for edge in self.removed_edges],
            },
            "uncertain_nodes": self.uncertain_nodes,
            "unresolved_edges": self.unresolved_edges,
            "evidence_gaps": self.gaps,
            "summary": self.summary(),
        }

    def format_text(self):
        lines = []
        if self.root_changed:
            lines.append(
                "Package root: %s -> %s (relocated)"
                % (
                    self.base.root,
                    self.target.root,
                )
            )
        else:
            lines.append("Package root: %s (unchanged)" % (self.base.root,))
        lines.append("Verdict: %s" % (self.verdict,))
        lines.append(
            "Retained: %d nodes, %d edges"
            % (len(self.retained_nodes), len(self.retained_edges))
        )
        lines.append(
            "Truly added: %d nodes, %d edges"
            % (len(self.added_nodes), len(self.added_edges))
        )
        lines.append(
            "Removed: %d nodes, %d edges"
            % (len(self.removed_nodes), len(self.removed_edges))
        )
        if self.relocated_nodes:
            lines.append("Relocated nodes: %d" % (len(self.relocated_nodes),))
            for change in self.relocated_nodes:
                lines.append("  ~ %s" % (change["identity"],))
        if self.changed_references:
            lines.append("Rewritten references: %d" % (len(self.changed_references),))
        if self.unresolved_edges:
            lines.append("Unresolved edges: %d" % (len(self.unresolved_edges),))
            for edge in self.unresolved_edges:
                lines.append(
                    "  [%s] %s -> %s (%s)"
                    % (
                        edge.get("side"),
                        edge.get("source"),
                        edge.get("raw_reference"),
                        edge.get("comparison_reason") or edge.get("reason"),
                    )
                )
        if self.inconclusive:
            lines.append("Evidence incomplete: yes")
        if self.uncertain_nodes:
            lines.append("Uncertain nodes: %d" % (len(self.uncertain_nodes),))
            for node in self.uncertain_nodes:
                lines.append("  ? %s (%s)" % (node["identity"], node["side"]))
        if self.added_nodes:
            lines.append("Added node identities:")
            for node in self.added_nodes:
                lines.append("  + %s" % (node.identity,))
        if self.added_edges:
            lines.append("Added edges:")
            for edge in self.added_edges:
                lines.append(
                    "  + %s -> %s [%s]" % (edge.source, edge.target, edge.command)
                )
        if self.removed_nodes:
            lines.append("Removed node identities:")
            for node in self.removed_nodes:
                lines.append("  - %s" % (node.identity,))
        if self.removed_edges:
            lines.append("Removed edges:")
            for edge in self.removed_edges:
                lines.append(
                    "  - %s -> %s [%s]" % (edge.source, edge.target, edge.command)
                )
        return "\n".join(lines) + "\n"


def compare_snapshots(base, target):
    """Compare two captured dependency snapshots."""

    return BundleDiff(base, target)


compare = compare_snapshots


def compare_bundles(
    base_root,
    target_root,
    base_executable=None,
    target_executable=None,
    extra_rpaths=(),
    follow_external=False,
):
    """Capture and compare two installed application packages."""

    base = capture_bundle(
        base_root,
        executable=base_executable,
        extra_rpaths=extra_rpaths,
        follow_external=follow_external,
    )
    target = capture_bundle(
        target_root,
        executable=target_executable,
        extra_rpaths=extra_rpaths,
        follow_external=follow_external,
    )
    return compare_snapshots(base, target)


capture_package = capture_bundle
compare_packages = compare_bundles


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="macho_bundlediff",
        description=(
            "Compare two application bundles using package-relative "
            "Mach-O dependency identities."
        ),
    )
    parser.add_argument("base_bundle")
    parser.add_argument("target_bundle")
    parser.add_argument("--base-executable")
    parser.add_argument("--target-executable")
    parser.add_argument(
        "--rpath",
        action="append",
        default=[],
        help="additional @rpath search directory (may be repeated)",
    )
    parser.add_argument(
        "--follow-external",
        action="store_true",
        help="also traverse dependencies outside the package root",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", help="write the report to this file")
    args = parser.parse_args(argv)

    result = compare_bundles(
        args.base_bundle,
        args.target_bundle,
        base_executable=args.base_executable,
        target_executable=args.target_executable,
        extra_rpaths=args.rpath,
        follow_external=args.follow_external,
    )
    if args.format == "json":
        report = json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n"
    else:
        report = result.format_text()
    if args.output:
        with open(args.output, "w") as fileobj:
            fileobj.write(report)
    else:
        sys.stdout.write(report)

    if result.content_changed:
        return 1
    if result.inconclusive:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
