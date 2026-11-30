"""Caller-declared scan responsibility scope and path matching."""

import os
import re
from dataclasses import dataclass
from pathlib import Path

from bandit.gate.config import normalise_config_path


_GLOB_CHARS = frozenset("*?[")


def has_glob_magic(value):
    return any(char in _GLOB_CHARS for char in value)


def _glob_to_regex(pattern):
    """Translate a POSIX-ish glob into a full-match regular expression."""
    regex = []
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if pattern.startswith("**/", index):
            # ``**/`` may match zero or more directory components.
            regex.append("(?:.*/)?")
            index += 3
        elif pattern.startswith("**", index):
            regex.append(".*")
            index += 2
        elif char == "*":
            regex.append("[^/]*")
            index += 1
        elif char == "?":
            regex.append("[^/]")
            index += 1
        elif char == "[":
            close = pattern.find("]", index + 1)
            if close == -1:
                regex.append(re.escape(char))
                index += 1
            else:
                content = pattern[index + 1 : close]
                if content.startswith("!"):
                    content = "^" + content[1:]
                regex.append("[" + content + "]")
                index = close + 1
        else:
            regex.append(re.escape(char))
            index += 1
    return "".join(regex)


def path_matches_glob(path, pattern):
    return re.fullmatch(_glob_to_regex(pattern), path) is not None


def path_covers(pattern, path):
    """Return whether ``pattern`` covers the concrete ``path``.

    A literal entry covers itself and everything below it.  A glob covers the
    paths it matches.  This makes both scope declarations and an observation's
    declared coverage usable as either a file, a directory or a pattern.
    """
    pattern = normalise_config_path(pattern)
    path = normalise_config_path(path)
    if not pattern or not path:
        return False
    if has_glob_magic(pattern):
        return path_matches_glob(path, pattern)
    pattern = pattern.rstrip("/")
    return path == pattern or path.startswith(pattern + "/")


def to_scope_path(value, root=None):
    """Normalise an observation path relative to the scope root."""
    value = os.path.expanduser(str(value))
    if root and os.path.isabs(value):
        try:
            value = os.path.relpath(value, os.path.abspath(root))
        except ValueError:
            pass
    return normalise_config_path(value)


@dataclass(frozen=True)
class ScopeSpec:
    """The artifacts the caller says the release gate is responsible for.

    ``required`` entries may be concrete files, directories or glob patterns.
    Directories and globs are expanded against ``root`` when it exists so that
    an unscanned file cannot be hidden behind an over-broad pattern.  When it
    does not exist the entry is kept verbatim and the gate fails closed.
    """

    required: tuple[str, ...]
    root: str | None = None

    def __post_init__(self):
        required = self.required
        if isinstance(required, (str, os.PathLike)):
            required = (str(required),)
        root = self.root
        if root is not None:
            root = os.path.expanduser(str(root))

        normalised = []
        for item in required:
            item = os.path.expanduser(str(item).strip())
            if root and os.path.isabs(item):
                try:
                    item = os.path.relpath(item, os.path.abspath(root))
                except ValueError:
                    pass
            normalised.append(normalise_config_path(item))
        required = tuple(normalised)
        if not required:
            raise ValueError("scope must contain at least one entry")
        if any(not item for item in required):
            raise ValueError("scope entries must not be empty")
        object.__setattr__(self, "required", required)
        object.__setattr__(self, "root", root)

    def resolve_artifacts(self):
        """Expand directories/globs to concrete artifacts when possible."""
        artifacts = []
        seen = set()
        root = self.root
        root_path = Path(root).resolve() if root else None

        def add(path):
            path = normalise_config_path(path)
            if path and path not in seen:
                seen.add(path)
                artifacts.append(path)

        for entry in self.required:
            expanded = self._expand_entry(entry, root_path)
            if expanded:
                for item in expanded:
                    add(item)
            else:
                add(entry)
        return tuple(artifacts)

    @staticmethod
    def _expand_entry(entry, root_path):
        if root_path is None or not root_path.is_dir():
            return ()
        if entry.startswith("../") or os.path.isabs(entry):
            return ()

        target = root_path / entry
        if not has_glob_magic(entry):
            if not target.is_dir():
                return ()
            return tuple(
                normalise_config_path(
                    os.path.relpath(item, root_path)
                )
                for item in sorted(target.rglob("*"))
                if item.is_file()
            )

        matches = [
            item
            for item in sorted(root_path.glob(entry))
            if item.is_file()
        ]
        return tuple(
            normalise_config_path(os.path.relpath(item, root_path))
            for item in matches
        )

    def contains(self, path, artifacts=None):
        """Return whether ``path`` belongs to the declared scope."""
        path = to_scope_path(path, self.root)
        for entry in self.required:
            if path_covers(entry, path):
                return True
        if artifacts:
            return any(path_covers(item, path) for item in artifacts)
        return False
