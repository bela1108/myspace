"""Offline impact analysis for YARA rule corpora.

This module answers a narrow release-review question: when a rule changes,
which other rules must be re-signed, and where is the available evidence
insufficient to approve automatically?

The analysis follows only explicit ``include`` statements and rule-name
references found in conditions.  Names are resolved inside each compilation
unit instead of globally, so equal rule names from unrelated sources do not
bleed into one another.  Missing includes, unparseable sources, duplicate
visible definitions and ambiguous references are reported for manual review.
"""
import argparse
import json
import os
import pathlib
import re
import sys
from dataclasses import dataclass, field

from plyara.core import Parser, Plyara
from plyara.utils import generate_hash


RULE_SUFFIXES = ('.yar', '.yara')
IGNORED_DIRECTORIES = {'.git', '.hg', '.svn', '.venv', 'node_modules', '__pycache__', 'third_party'}
IDENTIFIER_PATTERN = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')


@dataclass(frozen=True, order=True)
class RuleKey:
    """Identify one rule definition, including a duplicate occurrence."""

    source: str
    name: str
    ordinal: int = 0

    @property
    def qualified_name(self):
        """Return a stable human-readable identifier."""
        if self.ordinal:
            return f'{self.source}::{self.name}#{self.ordinal + 1}'
        return f'{self.source}::{self.name}'


@dataclass
class RuleDefinition:
    """Describe a parsed rule together with its provenance and condition references."""

    key: RuleKey
    private: bool
    global_scope: bool
    fingerprint: str
    references: tuple
    tags: tuple
    rule: dict = field(repr=False, compare=False)


@dataclass
class SourceFile:
    """Describe one YARA source file and the rules/includes it contributes."""

    label: str
    path: pathlib.Path
    rules: list = field(default_factory=list)
    includes: tuple = ()
    imports: tuple = ()
    missing_includes: tuple = ()
    error: str = None
    error_kind: str = 'parse_error'


@dataclass(frozen=True)
class Issue:
    """Describe a reason why a compilation unit cannot be approved automatically."""

    kind: str
    message: str
    source: str = None
    rule: str = None
    details: tuple = ()


@dataclass
class CompilationUnit:
    """Describe the rules visible from one entrypoint and their dependency graph."""

    root: str
    sources: tuple
    definitions: tuple
    by_name: dict
    dependencies: dict
    dependents: dict
    issues: list

    @property
    def keys(self):
        """Return all rule keys visible in this unit."""
        return {definition.key for definition in self.definitions}

    @property
    def blocking(self):
        """Return whether this unit has unresolved material or ambiguity."""
        return bool(self.issues)


class Corpus:
    """Represent a lazily loaded set of YARA sources linked by explicit includes."""

    def __init__(self, root, include_paths=()):
        """Initialize the corpus rooted at *root*.

        Args:
            root: Corpus root directory.
            include_paths: Additional include search paths.
        """
        self.root = pathlib.Path(root).resolve()
        if self.root.is_file():
            self.root = self.root.parent
        self.include_paths = tuple(pathlib.Path(path).resolve() for path in include_paths)
        self._by_path = {}
        self._by_label = {}
        self._include_edges = {}
        self._processed = set()

    def load(self, paths=None):
        """Load files under *paths*, or all rule files under the corpus root.

        Args:
            paths: Optional files or directories to load.

        Returns:
            Corpus: This corpus.
        """
        if paths is None:
            paths = [self.root]
        for path in paths:
            for rule_file in self.iter_rule_files(self.resolve_path(path)):
                self._load_file(rule_file)
        self._load_includes()
        return self

    def resolve_path(self, value):
        """Resolve a user supplied path relative to the corpus root.

        Args:
            value: Path to resolve.

        Returns:
            pathlib.Path: Absolute resolved path.
        """
        path = pathlib.Path(value)
        if not path.is_absolute():
            path = self.root / path
        return path.resolve()

    def iter_rule_files(self, base):
        """Yield rule files below a file or directory in stable order.

        Args:
            base: File or directory to scan.

        Yields:
            pathlib.Path: Rule file paths.
        """
        if base.is_file():
            yield base
            return
        if not base.is_dir():
            return
        for directory, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(
                name for name in dirnames
                if name not in IGNORED_DIRECTORIES and not name.startswith('.')
            )
            for filename in sorted(filenames):
                if filename.lower().endswith(RULE_SUFFIXES):
                    yield pathlib.Path(directory) / filename

    def ensure_file(self, path):
        """Load one source file and any includes it introduces.

        Args:
            path: Source file to load.

        Returns:
            SourceFile: Loaded source record.
        """
        source = self._load_file(self.resolve_path(path))
        self._load_includes()
        return source

    def entry_labels(self, entrypoints=None):
        """Return labels for explicit entrypoints or for all non-included roots.

        Args:
            entrypoints: Optional public entrypoint files.

        Returns:
            tuple: Stable source labels.
        """
        if entrypoints:
            labels = list()
            for entrypoint in entrypoints:
                path = self.resolve_path(entrypoint)
                if path.is_dir():
                    labels.extend(self._load_file(item).label for item in self.iter_rule_files(path))
                elif path.is_file():
                    labels.append(self._load_file(path).label)
                else:
                    raise FileNotFoundError(f'Entrypoint not found: {entrypoint}')
            self._load_includes()
            return tuple(dict.fromkeys(labels))

        included = {target for targets in self._include_edges.values() for target in targets}
        return tuple(sorted(label for label in self._by_label if label not in included))

    def all_definitions(self):
        """Yield every loaded rule definition."""
        for source in self._by_label.values():
            yield from source.rules

    def definition(self, key):
        """Return a definition by key or ``None``.

        Args:
            key: Rule key to find.

        Returns:
            RuleDefinition: Matching definition or ``None``.
        """
        for definition in self.all_definitions():
            if definition.key == key:
                return definition
        return None

    def build_unit(self, root_label):
        """Build the compilation unit rooted at *root_label*.

        Args:
            root_label: Entrypoint source label.

        Returns:
            CompilationUnit: Visible rules, dependencies and issues.
        """
        source_labels = self._include_closure(root_label)
        sources = [self._by_label[label] for label in source_labels if label in self._by_label]
        issues = list()
        definitions = list()
        imports = set()

        for source in sources:
            imports.update(source.imports)
            if source.error:
                issues.append(Issue(
                    source.error_kind,
                    source.error,
                    source=source.label,
                ))
            for target in source.missing_includes:
                issues.append(Issue(
                    'missing_include',
                    f'include "{target}" could not be resolved from {source.label}',
                    source=source.label,
                    details=(target,),
                ))
            if not source.error:
                definitions.extend(source.rules)

        by_name = {}
        for definition in definitions:
            by_name.setdefault(definition.key.name, list()).append(definition)

        for name, group in sorted(by_name.items()):
            if len(group) > 1:
                issues.append(Issue(
                    'duplicate_definition',
                    f'rule name "{name}" has {len(group)} visible definitions',
                    rule=name,
                    details=tuple(item.key.qualified_name for item in group),
                ))

        cycles = self._include_cycles(source_labels)
        for source, target in cycles:
            issues.append(Issue(
                'include_cycle',
                f'include cycle detected between {source} and {target}',
                source=source,
                details=(target,),
            ))

        global_names = {definition.key.name for definition in self.all_definitions()}
        dependencies = {definition.key: set() for definition in definitions}
        for definition in definitions:
            for reference in definition.references:
                candidates = by_name.get(reference, list())
                if not candidates:
                    if reference in imports:
                        continue
                    if reference in global_names:
                        issues.append(Issue(
                            'unresolved_reference',
                            f'rule "{reference}" is defined outside this compilation unit',
                            source=definition.key.source,
                            rule=definition.key.qualified_name,
                            details=(reference,),
                        ))
                    continue
                if len(candidates) > 1:
                    issues.append(Issue(
                        'ambiguous_reference',
                        f'reference "{reference}" matches multiple visible rules',
                        source=definition.key.source,
                        rule=definition.key.qualified_name,
                        details=tuple(item.key.qualified_name for item in candidates),
                    ))
                    continue
                target = candidates[0]
                if target.key == definition.key:
                    issues.append(Issue(
                        'self_reference',
                        f'rule "{definition.key.name}" references itself',
                        source=definition.key.source,
                        rule=definition.key.qualified_name,
                    ))
                    continue
                dependencies[definition.key].add(target.key)

        dependents = {definition.key: set() for definition in definitions}
        for source_key, target_keys in dependencies.items():
            for target_key in target_keys:
                dependents[target_key].add(source_key)

        return CompilationUnit(
            root=root_label,
            sources=source_labels,
            definitions=tuple(definitions),
            by_name=by_name,
            dependencies=dependencies,
            dependents=dependents,
            issues=issues,
        )

    def _load_file(self, path):
        """Load and parse one file, returning the cached source record.

        Args:
            path: Source file to load.

        Returns:
            SourceFile: Loaded source record.
        """
        path = path.resolve()
        cache_key = str(path)
        if cache_key in self._by_path:
            return self._by_path[cache_key]

        label = self._label(path)
        source = SourceFile(label=label, path=path)
        self._by_path[cache_key] = source
        self._by_label[label] = source

        try:
            input_string = path.read_text(encoding='utf-8')
        except OSError as error:
            source.error = f'{type(error).__name__}: {error}'
            source.error_kind = 'source_unreadable'
            return source

        parser = Plyara(store_raw_sections=False)
        parsed = list()
        try:
            parsed = parser.parse_string(input_string)
        except Exception as error:  # noqa: BLE001 - offline analysis must record bad inputs
            source.error = f'{type(error).__name__}: {error}'
            source.error_kind = 'parse_error'

        source.includes = tuple(dict.fromkeys(parser.includes))
        source.imports = tuple(sorted(parser.imports))

        if source.error:
            return source

        names = {}
        for rule in parsed:
            name = rule.get('rule_name')
            if not name:
                continue
            ordinal = names.get(name, 0)
            names[name] = ordinal + 1
            scopes = tuple(sorted(rule.get('scopes', list())))
            source.rules.append(RuleDefinition(
                key=RuleKey(label, name, ordinal),
                private='private' in scopes,
                global_scope='global' in scopes,
                fingerprint=_rule_fingerprint(rule),
                references=tuple(extract_rule_references(rule)),
                tags=tuple(sorted(rule.get('tags', list()))),
                rule=rule,
            ))

        return source

    def _load_includes(self):
        """Resolve every known include until no new sources are loaded."""
        while True:
            pending = [source for source in self._by_label.values() if source.label not in self._processed]
            if not pending:
                return
            for source in pending:
                targets = list()
                missing = list()
                for include in source.includes:
                    target = self._resolve_include(source, include)
                    if target is None:
                        missing.append(include)
                    else:
                        targets.append(self._load_file(target).label)
                self._include_edges[source.label] = tuple(dict.fromkeys(targets))
                source.missing_includes = tuple(missing)
                self._processed.add(source.label)

    def _resolve_include(self, source, include):
        """Resolve one include string using YARA-style search paths.

        Args:
            source: Source file containing the include.
            include: Include path string.

        Returns:
            pathlib.Path: Resolved file or ``None``.
        """
        include_path = pathlib.Path(include)
        candidates = list()
        if include_path.is_absolute():
            candidates.append(include_path)
        else:
            candidates.append(source.path.parent / include_path)
            candidates.extend(search_path / include_path for search_path in self.include_paths)
            candidates.append(self.root / include_path)
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _include_closure(self, root_label):
        """Return labels reachable from *root_label* through explicit includes.

        Args:
            root_label: Entrypoint source label.

        Returns:
            tuple: Reachable source labels sorted for determinism.
        """
        ordered = list()
        seen = set()
        stack = [root_label]
        while stack:
            label = stack.pop()
            if label in seen:
                continue
            seen.add(label)
            ordered.append(label)
            stack.extend(reversed(self._include_edges.get(label, tuple())))
        return tuple(sorted(ordered))

    def _include_cycles(self, labels):
        """Return include edges that participate in a cycle.

        Args:
            labels: Source labels in the unit.

        Returns:
            tuple: Source/target pairs that form a cycle.
        """
        label_set = set(labels)
        found = list()
        seen = set()
        for source in labels:
            for target in self._include_edges.get(source, tuple()):
                if target not in label_set:
                    continue
                edge = (source, target)
                if edge in seen:
                    continue
                seen.add(edge)
                if source == target or self._reaches(target, source):
                    found.append(edge)
        return tuple(found)

    def _reaches(self, start, target):
        """Return whether *target* is reachable from *start* by includes.

        Args:
            start: Starting source label.
            target: Target source label.

        Returns:
            bool: Whether the target is reachable.
        """
        seen = set()
        stack = [start]
        while stack:
            label = stack.pop()
            if label == target:
                return True
            if label in seen:
                continue
            seen.add(label)
            stack.extend(self._include_edges.get(label, tuple()))
        return False

    def _label(self, path):
        """Return a stable path label relative to the corpus root when possible.

        Args:
            path: Source path.

        Returns:
            str: Relative label or absolute path.
        """
        try:
            return path.resolve().relative_to(self.root).as_posix()
        except ValueError:
            return path.resolve().as_posix()


def _rule_fingerprint(rule):
    """Fingerprint rule logic and scope without depending on line numbers.

    Args:
        rule: Dict output from a parsed rule.

    Returns:
        str: Fingerprint string.
    """
    try:
        logic = generate_hash(rule)
    except Exception:  # noqa: BLE001 - analysis should still fingerprint unusual rules
        logic = repr((rule.get('strings', list()), rule.get('condition_terms', list())))
    scopes = ','.join(sorted(rule.get('scopes', list())))
    return f'{logic}|scopes={scopes}'


def extract_rule_references(rule):
    """Return bare identifiers that may refer to other YARA rules.

    Module accesses, string identifiers, loop variables, keywords and function
    calls are filtered.  The result is intentionally conservative: callers
    must resolve each name against the definitions visible in the compilation
    unit before treating it as a dependency.

    Args:
        rule: Dict output from a parsed rule.

    Returns:
        list: Candidate rule-name references in condition order.
    """
    terms = rule.get('condition_terms', list())
    loop_ranges = _loop_variable_ranges(terms)
    references = list()
    seen = set()

    for index, term in enumerate(terms):
        if not IDENTIFIER_PATTERN.match(term):
            continue
        if term in Parser.KEYWORDS:
            continue
        if _is_loop_variable(index, term, loop_ranges):
            continue

        previous = terms[index - 1] if index else None
        following = terms[index + 1] if index + 1 < len(terms) else None
        if previous == '.' or following == '.':
            continue
        if following == '(':
            continue
        if term in seen:
            continue
        seen.add(term)
        references.append(term)

    return references


def _loop_variable_ranges(terms):
    """Return token ranges and names belonging to ``for`` loop variables.

    Args:
        terms: Flat condition terms from Plyara.

    Returns:
        list: Tuples of (start, end, variable_names).
    """
    ranges = list()
    for index, term in enumerate(terms):
        if term != 'for':
            continue

        in_index = None
        depth = 0
        for cursor in range(index + 1, len(terms)):
            current = terms[cursor]
            if current == '(':
                depth += 1
            elif current == ')':
                depth -= 1
            elif depth == 0 and current == 'in':
                in_index = cursor
                break
            elif depth == 0 and current == ':':
                break
        if in_index is None:
            continue

        names = {
            item for item in terms[index + 1:in_index]
            if IDENTIFIER_PATTERN.match(item) and item not in Parser.KEYWORDS
        }
        if not names:
            continue

        colon_index = None
        depth = 0
        for cursor in range(in_index + 1, len(terms)):
            current = terms[cursor]
            if current == '(':
                depth += 1
            elif current == ')':
                depth -= 1
            elif depth == 0 and current == ':':
                colon_index = cursor
                break
        if colon_index is None:
            ranges.append((index, len(terms), names))
            continue

        body_start = colon_index + 1
        if body_start < len(terms) and terms[body_start] == '(':
            body_end = _matching_parenthesis(terms, body_start)
        else:
            body_end = body_start
        ranges.append((index, body_end, names))
    return ranges


def _matching_parenthesis(terms, start):
    """Return the index of the parenthesis matching the one at *start*.

    Args:
        terms: Flat condition terms from Plyara.
        start: Index of the opening parenthesis.

    Returns:
        int: Index of the matching closing parenthesis.
    """
    depth = 0
    for index in range(start, len(terms)):
        if terms[index] == '(':
            depth += 1
        elif terms[index] == ')':
            depth -= 1
            if depth == 0:
                return index
    return len(terms) - 1


def _is_loop_variable(index, term, loop_ranges):
    """Return whether a term is a variable declared by an enclosing loop.

    Args:
        index: Token index of the term.
        term: Token value.
        loop_ranges: Ranges returned by ``_loop_variable_ranges``.

    Returns:
        bool: Whether the term is a loop variable in this range.
    """
    return any(start <= index <= end and term in names for start, end, names in loop_ranges)


def _reverse_closure(unit, seed):
    """Return rules that transitively depend on *seed* in *unit*.

    Args:
        unit: Compilation unit to traverse.
        seed: Changed rule key.

    Returns:
        set: Dependent rule keys, excluding the seed.
    """
    found = set()
    stack = [seed]
    while stack:
        current = stack.pop()
        for dependent in unit.dependents.get(current, tuple()):
            if dependent not in found:
                found.add(dependent)
                stack.append(dependent)
    return found


def _forward_closure(unit, start):
    """Return all dependencies of *start* in *unit*, including itself.

    Args:
        unit: Compilation unit to traverse.
        start: Rule key to start from.

    Returns:
        set: Dependency rule keys, including the starting key.
    """
    found = {start}
    stack = [start]
    while stack:
        current = stack.pop()
        for dependency in unit.dependencies.get(current, tuple()):
            if dependency not in found:
                found.add(dependency)
                stack.append(dependency)
    return found


def _definition_index(corpus):
    """Index definitions by source/name, preserving duplicate occurrences.

    Args:
        corpus: Corpus to index.

    Returns:
        dict: Source/name pairs mapped to definitions.
    """
    index = {}
    for definition in corpus.all_definitions():
        index.setdefault((definition.key.source, definition.key.name), list()).append(definition)
    return index


def _diff_corpora(baseline, current):
    """Return changed and removed rule keys between two corpora.

    Args:
        baseline: Previous corpus.
        current: Current corpus.

    Returns:
        tuple: Changed key mapping and removed source/name pairs.
    """
    old_index = _definition_index(baseline)
    new_index = _definition_index(current)
    changed = {}
    removed = list()

    for identity, definitions in new_index.items():
        old_definitions = old_index.get(identity)
        old_hashes = sorted(item.fingerprint for item in old_definitions) if old_definitions else None
        new_hashes = sorted(item.fingerprint for item in definitions)
        if old_hashes is None:
            reason = 'added'
        elif old_hashes != new_hashes:
            reason = 'modified'
        else:
            continue
        for definition in definitions:
            changed[definition.key] = reason

    for identity in sorted(set(old_index) - set(new_index)):
        removed.append(identity)

    return changed, removed


def _parse_selector(selector):
    """Split a ``source::rule`` selector into source and rule name.

    Args:
        selector: Rule selector string or ``(source, rule)`` pair.

    Returns:
        tuple: Source (or ``None``) and rule name.
    """
    if isinstance(selector, (tuple, list)):
        if len(selector) != 2:
            raise ValueError('changed rule tuples must contain (source, rule)')
        return str(selector[0]), str(selector[1])
    text = str(selector)
    if '::' in text:
        source, name = text.split('::', 1)
        return source, name
    return None, text


def analyze_impact(root, changed_files=(), changed_rules=(), entrypoints=None,
                   include_paths=(), baseline=None, paths=None):
    """Analyze the re-signing closure for changed rules.

    Args:
        root: Corpus root directory.
        changed_files: Files (or directories) whose rules changed.
        changed_rules: Rule selectors, either ``rule_name`` or
            ``source::rule_name``.
        entrypoints: Public roots to analyze.  Defaults to files that are not
            included by any other loaded file.
        include_paths: Additional include search paths.
        baseline: Optional previous corpus root used to detect changed rules.
        paths: Optional initial files/directories to load instead of walking
            the entire corpus root.

    Returns:
        dict: JSON-serializable report with ``approve``, ``review`` and
        ``ignored`` lists.  Only ``approve`` entries may be re-signed without
        manual review.
    """
    corpus = Corpus(root, include_paths=include_paths).load(paths)
    changed = {}
    reviews = {}

    def add_review(kind, message, source=None, rule=None, details=(), entrypoints=()):
        """Aggregate one review item across all relevant entrypoints.

        Args:
            kind: Machine-readable review kind.
            message: Human-readable explanation.
            source: Optional source label.
            rule: Optional rule name.
            details: Optional supporting details.
            entrypoints: Entrypoints affected by the item.
        """
        identity = (kind, source, rule, message)
        record = reviews.setdefault(identity, {
            'kind': kind,
            'message': message,
            'source': source,
            'rule': rule,
            'details': tuple(details),
            'entrypoints': set(),
        })
        record['entrypoints'].update(entrypoints)

    for value in changed_files:
        path = corpus.resolve_path(value)
        if not path.exists():
            add_review('changed_file_missing', f'changed file not found: {value}', source=str(value))
            continue
        for rule_file in corpus.iter_rule_files(path):
            source = corpus.ensure_file(rule_file)
            if source.error:
                add_review(source.error_kind, source.error, source=source.label)
                continue
            if not source.rules:
                add_review('changed_file_has_no_rules', 'changed file defines no rules', source=source.label)
                continue
            for definition in source.rules:
                changed.setdefault(definition.key, 'explicit_file')

    scoped_selectors = list()
    name_selectors = list()
    for selector in changed_rules:
        source, name = _parse_selector(selector)
        if source is None:
            name_selectors.append(name)
        else:
            scoped_selectors.append((source, name))

    for source_name, rule_name in scoped_selectors:
        path = corpus.resolve_path(source_name)
        if not path.is_file():
            add_review('changed_rule_source_missing', f'source not found: {source_name}', source=source_name)
            continue
        source = corpus.ensure_file(path)
        if source.error:
            add_review(source.error_kind, source.error, source=source.label)
            continue
        matches = [definition for definition in source.rules if definition.key.name == rule_name]
        if not matches:
            add_review(
                'changed_rule_not_found',
                f'rule "{rule_name}" not found in {source.label}',
                source=source.label,
                rule=rule_name,
            )
            continue
        for definition in matches:
            changed.setdefault(definition.key, 'explicit_rule')

    if baseline is not None:
        baseline_corpus = Corpus(baseline, include_paths=include_paths).load()
        for source in baseline_corpus._by_label.values():
            if source.error:
                add_review(
                    'baseline_unreadable',
                    source.error,
                    source=source.label,
                )
        baseline_changed, removed = _diff_corpora(baseline_corpus, corpus)
        for key, reason in baseline_changed.items():
            changed.setdefault(key, reason)
        for source, rule in removed:
            add_review(
                'removed_rule',
                f'rule "{rule}" existed in the baseline but not in the current corpus',
                source=source,
                rule=rule,
            )

    entry_labels = corpus.entry_labels(entrypoints)
    units = [corpus.build_unit(label) for label in entry_labels]

    reachable = {}
    for unit in units:
        for definition in unit.definitions:
            reachable.setdefault(definition.key.name, {})[definition.key] = definition

    for name in name_selectors:
        candidates = list(reachable.get(name, {}).values())
        if not candidates:
            candidates = [
                definition for definition in corpus.all_definitions()
                if definition.key.name == name
            ]
        if len(candidates) == 1:
            changed.setdefault(candidates[0].key, 'explicit_rule')
        elif len(candidates) > 1:
            add_review(
                'ambiguous_change_target',
                f'rule name "{name}" matches multiple reachable definitions; identify the source',
                rule=name,
                details=tuple(item.key.qualified_name for item in sorted(candidates, key=lambda d: d.key)),
            )
        else:
            add_review('changed_rule_not_found', f'rule "{name}" not found', rule=name)

    for unit in units:
        for issue in unit.issues:
            add_review(
                issue.kind,
                issue.message,
                source=issue.source,
                rule=issue.rule,
                details=issue.details,
                entrypoints=(unit.root,),
            )

    approvals = {}
    blocked = {}
    changed_keys = set(changed)

    for unit in units:
        seeds = [key for key in changed_keys if key in unit.keys]
        if not seeds:
            continue
        impacted = set(seeds)
        for seed in seeds:
            impacted.update(_reverse_closure(unit, seed))
        for key in impacted:
            changed_dependencies = _forward_closure(unit, key) & changed_keys
            if not changed_dependencies and key in changed_keys:
                changed_dependencies = {key}
            if unit.blocking:
                record = blocked.setdefault(key, {'entrypoints': set(), 'reasons': set()})
                record['entrypoints'].add(unit.root)
                record['reasons'].update(issue.kind for issue in unit.issues)
                if key in approvals:
                    approvals.pop(key)
            else:
                record = approvals.setdefault(key, {'entrypoints': set(), 'changed': set()})
                record['entrypoints'].add(unit.root)
                record['changed'].update(changed_dependencies)

    for key, record in blocked.items():
        approvals.pop(key, None)
        add_review(
            'blocked_by_incomplete_context',
            f'{key.qualified_name} is in the changed dependency closure but surrounding material is not confirmable',
            source=key.source,
            rule=key.name,
            details=tuple(sorted(record['reasons'])),
            entrypoints=record['entrypoints'],
        )

    approve_records = list()
    for key, record in approvals.items():
        definition = corpus.definition(key)
        if definition is None:
            continue
        approve_records.append(_rule_record(
            key,
            definition,
            action='resign',
            reason='changed' if key in changed_keys else 'depends_on_changed_rule',
            entrypoints=record['entrypoints'],
            changed_rules={item.qualified_name for item in record['changed']},
        ))

    ignored = {}
    for key in changed:
        containing = [unit.root for unit in units if key in unit.keys]
        if not containing:
            ignored[key] = {
                'reason': 'unreferenced_by_entrypoints',
                'entrypoints': set(),
                'detail': 'changed rule is not visible from any analyzed entrypoint',
            }

    impacted_keys = set(approvals) | set(blocked)
    changed_names = {key.name for key in changed_keys}
    for definition in corpus.all_definitions():
        key = definition.key
        if key in changed_keys or key in impacted_keys or key.name not in changed_names:
            continue
        containing = {unit.root for unit in units if key in unit.keys}
        if not containing:
            continue
        changed_units = {
            unit.root for unit in units
            if any(seed in unit.keys for seed in changed_keys)
        }
        if containing & changed_units:
            continue
        ignored[key] = {
            'reason': 'same_name_outside_changed_dependency_closure',
            'entrypoints': containing,
            'detail': 'same-named definition is in a separate source group and does not depend on the change',
        }

    review_records = list()
    for record in reviews.values():
        item = {
            'kind': record['kind'],
            'message': record['message'],
        }
        if record['source'] is not None:
            item['source'] = record['source']
        if record['rule'] is not None:
            item['rule'] = record['rule']
        if record['details']:
            item['details'] = list(record['details'])
        item['entrypoints'] = sorted(record['entrypoints'])
        review_records.append(item)

    ignored_records = list()
    for key, record in ignored.items():
        definition = corpus.definition(key)
        if definition is None:
            continue
        item = _rule_record(
            key,
            definition,
            action=None,
            reason=record['reason'],
            entrypoints=record['entrypoints'],
            changed_rules=set(),
        )
        item['detail'] = record['detail']
        ignored_records.append(item)

    approve_records.sort(key=_record_sort_key)
    review_records.sort(key=_review_sort_key)
    ignored_records.sort(key=lambda item: (item['source'], item['rule'], item.get('reason', '')))

    changed_records = list()
    for key, reason in changed.items():
        definition = corpus.definition(key)
        if definition is None:
            continue
        changed_records.append({
            'source': key.source,
            'rule': key.name,
            'qualified': key.qualified_name,
            'private': definition.private,
            'reason': reason,
        })
    changed_records.sort(key=lambda item: (item['source'], item['rule'], item['qualified']))

    return {
        'analysis': 'yara-rule-impact',
        'version': 1,
        'root': str(corpus.root),
        'baseline': str(pathlib.Path(baseline).resolve()) if baseline is not None else None,
        'entrypoints': list(entry_labels),
        'changed': changed_records,
        'approve': approve_records,
        'review': review_records,
        'ignored': ignored_records,
        'summary': {
            'changed': len(changed_records),
            'approve': len(approve_records),
            'review': len(review_records),
            'ignored': len(ignored_records),
            'complete': not review_records,
        },
    }


def _rule_record(key, definition, action, reason, entrypoints, changed_rules):
    """Build a JSON-serializable rule record.

    Args:
        key: Rule key.
        definition: Parsed rule definition.
        action: Optional action such as ``resign``.
        reason: Why the rule is in the report.
        entrypoints: Entrypoints that reach the rule.
        changed_rules: Changed rules in its dependency closure.

    Returns:
        dict: JSON-serializable record.
    """
    record = {
        'source': key.source,
        'rule': key.name,
        'qualified': key.qualified_name,
        'private': definition.private,
        'reason': reason,
        'entrypoints': sorted(entrypoints),
        'changed_rules': sorted(changed_rules),
    }
    if action is not None:
        record['action'] = action
    if key.ordinal:
        record['ordinal'] = key.ordinal + 1
    return record


def _record_sort_key(item):
    """Sort approve records deterministically.

    Args:
        item: Approve record.

    Returns:
        tuple: Sort key.
    """
    return item['source'], item['rule'], item.get('ordinal', 1)


def _review_sort_key(item):
    """Sort review records deterministically.

    Args:
        item: Review record.

    Returns:
        tuple: Sort key.
    """
    return item['kind'], item.get('source', ''), item.get('rule', ''), item['message']


def main(argv=None):
    """Run the offline impact analysis command line interface.

    Args:
        argv: Optional argument list for testing.

    Returns:
        int: Process exit status.
    """
    argument_parser = argparse.ArgumentParser(
        description='Analyze the re-signing closure for changed YARA rules.',
    )
    argument_parser.add_argument('corpus', nargs='?', default='.', help='Corpus root directory.')
    argument_parser.add_argument('--entry', action='append', default=list(), metavar='FILE',
                                 help='Public entrypoint file. May be repeated.')
    argument_parser.add_argument('--changed-file', action='append', default=list(), metavar='FILE',
                                 help='File or directory whose rules changed. May be repeated.')
    argument_parser.add_argument('--changed-rule', action='append', default=list(), metavar='SELECTOR',
                                 help='Changed rule name or source::rule name. May be repeated.')
    argument_parser.add_argument('--include-path', action='append', default=list(), metavar='DIR',
                                 help='Additional include search path. May be repeated.')
    argument_parser.add_argument('--path', action='append', default=list(), metavar='PATH',
                                 help='Limit initial discovery to this file or directory.')
    argument_parser.add_argument('--baseline', metavar='DIR',
                                 help='Previous corpus root used to detect changed rules.')
    argument_parser.add_argument('--indent', type=int, default=2, help='JSON indentation width.')
    argument_parser.add_argument('--require-complete', action='store_true',
                                 help='Exit with status 1 when manual review is required.')
    arguments = argument_parser.parse_args(argv)

    try:
        report = analyze_impact(
            arguments.corpus,
            changed_files=arguments.changed_file,
            changed_rules=arguments.changed_rule,
            entrypoints=arguments.entry or None,
            include_paths=arguments.include_path,
            baseline=arguments.baseline,
            paths=arguments.path or None,
        )
    except (FileNotFoundError, ValueError) as error:
        argument_parser.error(str(error))
        return 2

    print(json.dumps(report, indent=arguments.indent, sort_keys=False))
    if arguments.require_complete and report['review']:
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
