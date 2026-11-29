# Copyright 2025 plyara Maintainers
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Check that reusing one Plyara parser keeps caller batches isolated."""
import random
import string
import unittest
from dataclasses import dataclass

from plyara import Plyara
from plyara.exceptions import ParseTypeError


SEED = 20261130
BATCH_IDS = ('b0', 'b1', 'b2', 'b3', 'b4')
CONTROL_BATCHES = ('b0', 'b3')
ALPHABET = string.ascii_lowercase + string.digits


@dataclass(frozen=True)
class ExpectedRule:
    """Visible caller metadata registered for one generated rule."""

    batch: str
    name: str
    ordinal: int
    marker: str
    value: str
    scope: str
    tags: tuple

    def render(self):
        """Render the rule as YARA text using a simple fixed string."""
        scope = f'{self.scope} ' if self.scope else ''
        tags = f" : {' '.join(self.tags)}" if self.tags else ''
        return (
            f'{scope}rule {self.name}{tags}\n'
            '{\n'
            '    meta:\n'
            f'        batch = "{self.batch}"\n'
            f'        marker = "{self.marker}"\n'
            f'        ordinal = {self.ordinal}\n'
            '    strings:\n'
            f'        $s = "{self.value}"\n'
            '    condition:\n'
            '        $s\n'
            '}\n'
        )


class BatchContaminationError(AssertionError):
    """Raised when output metadata does not match the caller's registered batch."""


class BatchMaintainer:
    """Caller protocol that clears parser state before and after every batch."""

    def __init__(self, parser=None):
        """Create a maintainer around an optional shared parser."""
        self.parser = parser or Plyara(meta_as_kv=True)

    def cleanup(self):
        """Reset all retained parser state."""
        self.parser.clear()

    def parse_batch(self, text):
        """Parse one batch and return a snapshot detached from parser state."""
        self.cleanup()
        try:
            return [dict(rule) for rule in self.parser.parse_string(text)]
        finally:
            self.cleanup()


class NonCleaningMaintainer(BatchMaintainer):
    """Deliberate stand-in that never clears retained parser state."""

    def cleanup(self):
        """Keep every previous batch, reproducing the leak deterministically."""


def build_batches(seed=SEED):
    """Build fixed-seed batches and the caller's visible metadata registry."""
    rng = random.Random(seed)
    batches = {}
    registry = {}
    ordinal = 0

    for batch in BATCH_IDS:
        rules = []
        for _ in range(rng.randint(2, 4)):
            ordinal += 1
            value = ''.join(rng.choice(ALPHABET) for _ in range(rng.randint(10, 18)))
            marker = f'{ordinal:04x}-{rng.getrandbits(16):04x}'
            scope = 'private' if rng.random() < 0.5 else ''
            rule = ExpectedRule(
                batch=batch,
                name=f'{batch}_r{ordinal}',
                ordinal=ordinal,
                marker=marker,
                value=value,
                scope=scope,
                tags=(f'tag_{batch}_{ordinal}',),
            )
            rules.append(rule)
            registry[marker] = rule

        if batch in CONTROL_BATCHES:
            ordinal += 1
            control = ExpectedRule(
                batch=batch,
                name='shared_control',
                ordinal=ordinal,
                marker=f'control-{batch}',
                value='same_fixed_string',
                scope='private',
                tags=('control_tag',),
            )
            rules.append(control)
            registry[control.marker] = control

        batches[batch] = tuple(rules)

    return batches, registry


def build_broken_batch():
    """Build a deterministic malformed batch and its caller-registered metadata.

    The emoji makes the lexer fail after the metadata has already been retained.
    """
    rule = ExpectedRule(
        batch='broken',
        name='broken_rule',
        ordinal=999,
        marker='broken-marker',
        value='broken_value',
        scope='private',
        tags=('tag_broken',),
    )
    text = (
        'private rule broken_rule : tag_broken\n'
        '{\n'
        '    meta:\n'
        '        batch = "broken"\n'
        '        marker = "broken-marker"\n'
        '        ordinal = 999\n'
        '    strings:\n'
        '        $bad = "broken_value"\n'
        '    condition:\n'
        '        $bad and \U0001F525\n'
        '}\n'
    )
    return text, rule


def metadata_pairs(rule):
    """Return metadata keys and values in the order emitted by the parser."""
    pairs = []
    for item in rule.get('metadata', []):
        if len(item) != 1:
            raise BatchContaminationError(f'rule {rule.get("rule_name")!r} has malformed metadata {item!r}')
        pairs.append(next(iter(item.items())))
    return pairs


def verify_batch(batch, rules, outputs, registry):
    """Assert every output matches the caller registry for the true batch."""
    expected_names = sorted(rule.name for rule in rules)
    actual_names = sorted(output.get('rule_name') for output in outputs)
    if actual_names != expected_names:
        raise BatchContaminationError(f'batch {batch}: expected rules {expected_names}, got {actual_names}')

    for output in outputs:
        pairs = metadata_pairs(output)
        markers = [value for key, value in pairs if key == 'marker']
        if not markers:
            raise BatchContaminationError(f'batch {batch}: rule {output.get("rule_name")!r} has no marker')

        for marker in markers:
            registered = registry.get(marker)
            if registered is None:
                raise BatchContaminationError(f'batch {batch}: unregistered marker {marker!r}')
            if registered.batch != batch:
                raise BatchContaminationError(
                    f'batch {batch}: rule {output.get("rule_name")!r} carries retained marker {marker!r} '
                    f'registered to batch {registered.batch!r}'
                )

        if len(markers) != 1:
            raise BatchContaminationError(f'batch {batch}: rule {output.get("rule_name")!r} has markers {markers!r}')

        expected = registry[markers[0]]
        if output.get('rule_name') != expected.name:
            raise BatchContaminationError(
                f'batch {batch}: marker {markers[0]!r} is registered to {expected.name!r}, '
                f'not {output.get("rule_name")!r}'
            )

        expected_metadata = [
            {'batch': expected.batch},
            {'marker': expected.marker},
            {'ordinal': expected.ordinal},
        ]
        if output.get('metadata') != expected_metadata:
            raise BatchContaminationError(
                f'batch {batch}: rule {expected.name!r} metadata {output.get("metadata")!r} '
                f'does not equal registered {expected_metadata!r}'
            )

        expected_scopes = [expected.scope] if expected.scope else []
        if output.get('scopes', []) != expected_scopes:
            raise BatchContaminationError(
                f'batch {batch}: rule {expected.name!r} scopes {output.get("scopes", [])!r} '
                f'do not equal registered {expected_scopes!r}'
            )
        if output.get('tags', []) != list(expected.tags):
            raise BatchContaminationError(
                f'batch {batch}: rule {expected.name!r} tags {output.get("tags", [])!r} '
                f'do not equal registered {list(expected.tags)!r}'
            )

        expected_strings = [{'name': '$s', 'value': expected.value, 'type': 'text'}]
        if output.get('strings') != expected_strings:
            raise BatchContaminationError(
                f'batch {batch}: rule {expected.name!r} strings {output.get("strings")!r} '
                f'do not equal registered {expected_strings!r}'
            )
        if output.get('condition_terms') != ['$s']:
            raise BatchContaminationError(
                f'batch {batch}: rule {expected.name!r} condition terms {output.get("condition_terms")!r}'
            )


class TestReusedParserBatchIsolation(unittest.TestCase):
    """Check a reused parser never mixes caller-registered batches."""

    def setUp(self):
        """Build the deterministic batch fixture once."""
        self.batches, self.registry = build_batches()

    def test_fixture_is_deterministic(self):
        """The fixed seed rebuilds identical batches and registry."""
        self.assertEqual(build_batches(), (self.batches, self.registry))

    def test_cleaned_batches_match_registered_metadata(self):
        """Each cleaned batch contains only the rules registered to that batch."""
        maintainer = BatchMaintainer()
        for batch, rules in self.batches.items():
            text = '\n'.join(rule.render() for rule in rules)
            outputs = maintainer.parse_batch(text)
            verify_batch(batch, rules, outputs, self.registry)

        self.assertEqual(maintainer.parser.rules, [])
        self.assertEqual(maintainer.parser.current_rule, {})

    def test_same_name_same_scope_control(self):
        """Identical same-scope controls are separated only by visible metadata."""
        controls = [
            next(rule for rule in self.batches[batch] if rule.name == 'shared_control')
            for batch in CONTROL_BATCHES
        ]
        self.assertEqual(
            [(rule.name, rule.value, rule.scope, rule.tags) for rule in controls],
            [('shared_control', 'same_fixed_string', 'private', ('control_tag',))] * 2,
        )
        self.assertNotEqual(controls[0].marker, controls[1].marker)

        maintainer = BatchMaintainer()
        for batch, expected in zip(CONTROL_BATCHES, controls):
            rules = self.batches[batch]
            outputs = maintainer.parse_batch('\n'.join(rule.render() for rule in rules))
            verify_batch(batch, rules, outputs, self.registry)
            parsed_control = next(rule for rule in outputs if rule['rule_name'] == 'shared_control')
            self.assertEqual(parsed_control['metadata'], [
                {'batch': expected.batch},
                {'marker': expected.marker},
                {'ordinal': expected.ordinal},
            ])

    def test_parse_error_leaves_next_batch_clean(self):
        """A failed batch is cleared so the next batch shows only new content."""
        maintainer = BatchMaintainer()
        broken, _ = build_broken_batch()

        with self.assertRaises(ParseTypeError):
            maintainer.parse_batch(broken)

        self.assertEqual(maintainer.parser.rules, [])
        self.assertEqual(maintainer.parser.current_rule, {})
        self.assertEqual(maintainer.parser._stringnames, set())

        rules = self.batches['b1']
        outputs = maintainer.parse_batch('\n'.join(rule.render() for rule in rules))
        verify_batch('b1', rules, outputs, self.registry)
        self.assertEqual(len(outputs), len(rules))
        self.assertNotIn('broken', repr(outputs))

    def test_non_cleaning_stand_in_fails_reproducibly(self):
        """The no-cleanup double is caught with a stable, readable diagnostic."""
        maintainer = NonCleaningMaintainer()
        first_rules = self.batches['b0']
        second_rules = self.batches['b1']
        verify_batch('b0', first_rules, maintainer.parse_batch(
            '\n'.join(rule.render() for rule in first_rules)), self.registry)

        second_outputs = maintainer.parse_batch('\n'.join(rule.render() for rule in second_rules))
        with self.assertRaisesRegex(BatchContaminationError, r'batch b1: expected rules .* got .*b0_r'):
            verify_batch('b1', second_rules, second_outputs, self.registry)

    def test_non_cleaning_stand_in_after_error_fails_reproducibly(self):
        """Skipping cleanup after an error writes the old batch markers onto the new rule."""
        maintainer = NonCleaningMaintainer()
        broken, broken_rule = build_broken_batch()
        registry = dict(self.registry)
        registry[broken_rule.marker] = broken_rule
        with self.assertRaises(ParseTypeError):
            maintainer.parse_batch(broken)

        rules = self.batches['b1']
        outputs = maintainer.parse_batch('\n'.join(rule.render() for rule in rules))
        with self.assertRaisesRegex(
            BatchContaminationError,
            r"retained marker 'broken-marker' registered to batch 'broken'",
        ):
            verify_batch('b1', rules, outputs, registry)


if __name__ == '__main__':
    unittest.main(verbosity=2)
