# This file is part of CycloneDX Python Library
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
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.


from json import loads as json_loads
from tempfile import TemporaryDirectory
from unittest import TestCase
from uuid import UUID

from packageurl import PackageURL

from cyclonedx.contrib.bom.lineage import (
    AdmissionDecision,
    AdmissionLedger,
    BuildActivity,
    ComponentIdentity,
    LineageReconciler,
    ReviewReason,
    TransitionKind,
    reconcile_documents,
    recompute_lineage,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, Pedigree
from cyclonedx.output.json import JsonV1Dot7


def _component(name: str, *, version: str = '1.0.0', namespace: str = 'acme',
               bom_ref: str = None) -> Component:
    return Component(
        name=name,
        version=version,
        group=namespace,
        bom_ref=bom_ref,
        purl=PackageURL(type='pypi', namespace=namespace, name=name, version=version),
    )


def _bom(*components: Component, serial: str) -> Bom:
    return Bom(components=components, serial_number=UUID(serial))


class TestOfflineLineage(TestCase):

    def setUp(self) -> None:
        self.bundle = _component('bundle', bom_ref='bundle')
        self.shared = _component('shared', bom_ref='shared')
        self.old_lib = _component('lib', bom_ref='old-lib')
        self.previous = _bom(
            self.bundle, self.shared, self.old_lib,
            serial='00000000-0000-0000-0000-000000000001',
        )
        self.ledger = AdmissionLedger()
        for component in (self.bundle, self.shared, self.old_lib):
            self.ledger.admit(component, reason='initial admission')

    def _current_line(self) -> tuple[Bom, Component, Component, Component, Component, Component]:
        core = _component('lib-core', bom_ref='core')
        extra = _component('lib-extra', bom_ref='extra')
        shared = _component('shared', bom_ref='shared-new-ref')
        other_source = _component('lib', namespace='other-source', bom_ref='other-lib')
        brand_new = _component('brand-new', bom_ref='brand-new')
        return (
            _bom(core, extra, shared, other_source, brand_new,
                 serial='00000000-0000-0000-0000-000000000002'),
            core, extra, shared, other_source, brand_new,
        )

    def test_shared_dependency_and_build_backed_split_carry_admission(self) -> None:
        current, core, extra, shared, _, _ = self._current_line()
        activity = BuildActivity(
            'build-independent-releases',
            task_type='build',
            inputs=(self.bundle,),
            outputs=(core, extra),
        )

        report = LineageReconciler(self.ledger, (activity,)).reconcile(self.previous, current)

        self.assertEqual(('core', 'extra', 'shared-new-ref'), report.inherited_refs)
        self.assertEqual(('brand-new', 'other-lib'), report.review_component_refs)
        self.assertEqual(1, len(report.transitions))
        self.assertTrue(report.transitions[0].verified)
        self.assertEqual(TransitionKind.SPLIT, report.transitions[0].kind)

    def test_split_without_build_activity_reviews_every_output(self) -> None:
        current, core, extra, _, _, _ = self._current_line()
        core.pedigree = Pedigree(ancestors=(self.bundle,))
        extra.pedigree = Pedigree(ancestors=(self.bundle,))

        report = LineageReconciler(self.ledger).reconcile(self.previous, current)

        review = {item.component_ref: item for item in report.review_required}
        self.assertEqual(ReviewReason.UNVERIFIED_TRANSITION, review['core'].reason)
        self.assertEqual(ReviewReason.UNVERIFIED_TRANSITION, review['extra'].reason)
        self.assertIn('no explicit build activity', review['core'].detail)

    def test_merge_without_build_task_type_is_not_admitted(self) -> None:
        left = _component('left', bom_ref='left')
        right = _component('right', bom_ref='right')
        previous = _bom(left, right, serial='00000000-0000-0000-0000-000000000003')
        self.ledger.admit(left)
        self.ledger.admit(right)
        merged = _component('merged', bom_ref='merged')
        merged.pedigree = Pedigree(ancestors=(left, right))
        current = _bom(merged, serial='00000000-0000-0000-0000-000000000004')
        activity = BuildActivity(
            'merge-without-build',
            task_type='merge',
            inputs=(left, right),
            outputs=(merged,),
        )

        report = LineageReconciler(self.ledger, (activity,)).reconcile(previous, current)

        self.assertEqual((), report.inherited)
        self.assertEqual(('merged',), report.review_component_refs)
        self.assertEqual(ReviewReason.UNVERIFIED_TRANSITION, report.review_required[0].reason)
        self.assertIn('explicit build task type required', report.review_required[0].detail)

    def test_merge_with_build_activity_carries_admission(self) -> None:
        left = _component('left', bom_ref='left')
        right = _component('right', bom_ref='right')
        previous = _bom(left, right, serial='00000000-0000-0000-0000-000000000003')
        self.ledger.admit(left)
        self.ledger.admit(right)
        merged = _component('merged', bom_ref='merged')
        current = _bom(merged, serial='00000000-0000-0000-0000-000000000004')
        activity = BuildActivity(
            'merge-1',
            task_types=('build',),
            inputs=(left, right),
            outputs=(merged,),
        )

        report = LineageReconciler(self.ledger, (activity,)).reconcile(previous, current)

        self.assertEqual(('merged',), report.inherited_refs)
        self.assertEqual((), report.review_required)
        self.assertEqual(TransitionKind.MERGE, report.transitions[0].kind)

    def test_same_name_different_source_is_reviewed_not_inherited(self) -> None:
        current, _, _, _, other_source, _ = self._current_line()
        activity = BuildActivity(
            'build-independent-releases',
            task_type='build',
            inputs=(self.bundle,),
            outputs=tuple(c for c in current.components if c.bom_ref.value in ('core', 'extra')),
        )

        report = LineageReconciler(self.ledger, (activity,)).reconcile(self.previous, current)
        review = {item.component_ref: item for item in report.review_required}

        self.assertIn('other-lib', review)
        self.assertEqual(ReviewReason.SOURCE_CHANGED, review['other-lib'].reason)
        self.assertEqual(ComponentIdentity.from_component(self.old_lib), review['other-lib'].previous)

    def test_new_components_are_listed_individually(self) -> None:
        current, core, extra, _, _, _ = self._current_line()
        activity = BuildActivity(
            'build-independent-releases', task_type='build',
            inputs=(self.bundle,), outputs=(core, extra),
        )

        report = LineageReconciler(self.ledger, (activity,)).reconcile(self.previous, current)

        self.assertEqual(2, len(report.review_required))
        self.assertEqual({'brand-new', 'other-lib'}, set(report.review_component_refs))
        for item in report.review_required:
            self.assertTrue(item.bom_ref)
            self.assertTrue(item.detail)

    def test_one_to_one_replacement_does_not_transfer(self) -> None:
        replacement = _component('lib', namespace='new-source', bom_ref='replacement')
        current = _bom(replacement, serial='00000000-0000-0000-0000-000000000005')
        activity = BuildActivity(
            'rebuild-one', task_type='build',
            inputs=(self.old_lib,), outputs=(replacement,),
        )

        report = LineageReconciler(self.ledger, (activity,)).reconcile(self.previous, current)

        self.assertEqual((), report.inherited)
        self.assertEqual(('replacement',), report.review_component_refs)
        self.assertEqual(ReviewReason.REPLACEMENT_NOT_ALLOWED, report.review_required[0].reason)

    def test_recompute_keeps_historical_records_queryable(self) -> None:
        current, core, extra, _, _, _ = self._current_line()
        activity = BuildActivity(
            'build-independent-releases', task_type='build',
            inputs=(self.bundle,), outputs=(core, extra),
        )
        before = len(self.ledger)

        first = recompute_lineage(self.ledger, self.previous, current, activities=(activity,))
        second = recompute_lineage(self.ledger, self.previous, current, activities=(activity,))

        self.assertEqual(first.review_component_refs, second.review_component_refs)
        self.assertEqual(before, len(self.ledger))
        history = self.ledger.history(self.old_lib)
        self.assertEqual(1, len(history))
        self.assertEqual(AdmissionDecision.ADMITTED, history[0].decision)
        self.assertEqual('initial admission', history[0].reason)

    def test_two_release_lines_share_history_without_overwriting(self) -> None:
        shared_a = _component('shared', bom_ref='shared-a')
        core = _component('lib-core', bom_ref='core-a')
        extra = _component('lib-extra', bom_ref='extra-a')
        line_a = _bom(core, extra, shared_a, serial='00000000-0000-0000-0000-000000000011')
        activity_a = BuildActivity(
            'build-line-a', task_type='build',
            inputs=(self.bundle,), outputs=(core, extra),
        )
        shared_b = _component('shared', bom_ref='shared-b')
        cli = _component('lib-cli', bom_ref='cli-b')
        docs = _component('lib-docs', bom_ref='docs-b')
        line_b = _bom(cli, docs, shared_b, serial='00000000-0000-0000-0000-000000000012')
        activity_b = BuildActivity(
            'build-line-b', task_type='build',
            inputs=(self.bundle,), outputs=(cli, docs),
        )

        report_a = LineageReconciler(self.ledger, (activity_a,)).reconcile(self.previous, line_a)
        self.ledger.commit_report(report_a)
        report_b = LineageReconciler(self.ledger, (activity_b,)).reconcile(self.previous, line_b)

        self.assertTrue(report_a.is_clean)
        self.assertTrue(report_b.is_clean)
        self.assertEqual(1, len(self.ledger.history(self.bundle)))
        self.assertIn('shared-b', report_b.inherited_refs)

    def test_commit_report_appends_and_remains_idempotent(self) -> None:
        current, core, extra, _, _, _ = self._current_line()
        activity = BuildActivity(
            'build-independent-releases', task_type='build',
            inputs=(self.bundle,), outputs=(core, extra),
        )
        report = LineageReconciler(self.ledger, (activity,)).reconcile(self.previous, current)
        before = len(self.ledger)

        self.ledger.commit_report(report, reviewer='release-bot')
        after_first = len(self.ledger)
        self.ledger.commit_report(report, reviewer='release-bot')

        self.assertGreater(after_first, before)
        self.assertEqual(after_first, len(self.ledger))
        self.assertEqual(1, len(self.ledger.history(self.old_lib)))
        self.assertTrue(self.ledger.history(self.shared))

    def test_ledger_json_round_trip(self) -> None:
        with TemporaryDirectory() as directory:
            path = f'{directory}/ledger.json'
            self.ledger.save(path)
            restored = AdmissionLedger.load(path)

        self.assertEqual(self.ledger.to_dict(), restored.to_dict())
        self.assertTrue(restored.is_admitted(self.shared))

    def test_build_activity_extracted_from_formulation(self) -> None:
        document = {
            'formulation': [{
                'workflows': [{
                    'bom-ref': 'build-workflow',
                    'taskTypes': ['build'],
                    'inputs': [{'resource': {'ref': 'bundle'}}],
                    'outputs': [
                        {'resource': {'ref': 'core'}},
                        {'resource': {'ref': 'extra'}},
                    ],
                }],
            }],
        }

        activities = BuildActivity.from_document(document)

        self.assertEqual(1, len(activities))
        self.assertEqual('build-workflow', activities[0].activity_id)
        self.assertEqual(('build',), activities[0].task_types)
        self.assertEqual(('bundle',), activities[0].input_refs)
        self.assertEqual(('core', 'extra'), activities[0].output_refs)

    def test_reconcile_documents_uses_embedded_formulation(self) -> None:
        current, core, extra, _, _, _ = self._current_line()
        current_document = json_loads(JsonV1Dot7(current).output_as_string())
        current_document['formulation'] = [{
            'workflows': [{
                'bom-ref': 'build-workflow',
                'taskTypes': ['build'],
                'inputs': [{'resource': {'ref': 'bundle'}}],
                'outputs': [
                    {'resource': {'ref': 'core'}},
                    {'resource': {'ref': 'extra'}},
                ],
            }],
        }]
        previous_document = json_loads(JsonV1Dot7(self.previous).output_as_string())

        report = reconcile_documents(previous_document, current_document, ledger=self.ledger)

        self.assertIn('core', report.inherited_refs)
        self.assertIn('extra', report.inherited_refs)
