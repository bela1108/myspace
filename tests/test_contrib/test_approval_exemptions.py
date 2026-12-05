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

from unittest import TestCase

from packageurl import PackageURL

from cyclonedx.contrib.approval.exemptions import (
    ApprovalDecision,
    ComponentExemption,
    ExemptionEvaluator,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentScope, Swid


class TestExemptionEvaluator(TestCase):

    def test_exempt_despite_changed_bom_ref(self) -> None:
        exemption = ComponentExemption(
            name='vendor-test-package',
            purl='pkg:pypi/vendor-test-package@1.2.3',
            version='1.2.3',
            scope=ComponentScope.OPTIONAL,
            reason='internal scan exemption for the vendor test package')
        component = Component(
            name='vendor-test-package',
            bom_ref='build-4711/new-bom-ref-scheme',
            version='1.2.3',
            scope=ComponentScope.OPTIONAL,
            purl=PackageURL.from_string('pkg:pypi/vendor-test-package@1.2.3'))
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.EXEMPT, approval.decision)
        self.assertIs(exemption, approval.exemption)

    def test_exempt_despite_changed_name(self) -> None:
        exemption = ComponentExemption(
            name='vendor-test-package',
            purl='pkg:pypi/vendor-test-package@1.2.3',
            version='1.2.3')
        component = Component(
            name='vendor-test-package-py3-linux-x86_64',
            bom_ref='build-4712/another-ref',
            version='1.2.3',
            purl=PackageURL.from_string('pkg:pypi/vendor-test-package@1.2.3'))
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.EXEMPT, approval.decision)

    def test_same_name_different_source_reenters_security_review(self) -> None:
        exemption = ComponentExemption(
            name='vendor-test-package',
            purl='pkg:pypi/vendor-test-package@1.2.3',
            version='1.2.3')
        component = Component(
            name='vendor-test-package',
            bom_ref='build-4713/ref',
            version='1.2.3',
            purl=PackageURL.from_string('pkg:github/acme/vendor-test-package@1.2.3'))
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.SECURITY_REVIEW, approval.decision)
        self.assertIsNone(approval.exemption)

    def test_version_mismatch_reenters_security_review(self) -> None:
        exemption = ComponentExemption(
            purl='pkg:pypi/vendor-test-package@1.2.3',
            version='1.2.3')
        component = Component(
            name='vendor-test-package',
            version='2.0.0',
            purl=PackageURL.from_string('pkg:pypi/vendor-test-package@2.0.0'))
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.SECURITY_REVIEW, approval.decision)

    def test_scope_mismatch_reenters_security_review(self) -> None:
        exemption = ComponentExemption(
            purl='pkg:pypi/vendor-test-package@1.2.3',
            version='1.2.3',
            scope=ComponentScope.OPTIONAL)
        component = Component(
            name='vendor-test-package',
            version='1.2.3',
            scope=ComponentScope.REQUIRED,
            purl=PackageURL.from_string('pkg:pypi/vendor-test-package@1.2.3'))
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.SECURITY_REVIEW, approval.decision)

    def test_no_name_fallback_for_component_without_identifiers(self) -> None:
        exemption = ComponentExemption(
            name='vendor-test-package',
            purl='pkg:pypi/vendor-test-package@1.2.3',
            version='1.2.3')
        component = Component(
            name='vendor-test-package',
            bom_ref='build-4714/ref',
            version='1.2.3')
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.MANUAL_REVIEW, approval.decision)
        self.assertIsNone(approval.exemption)

    def test_undeterminable_exemption_never_auto_applies(self) -> None:
        exemption = ComponentExemption(
            name='vendor-test-package',
            reason='legacy exemption without persistent identifiers')
        component = Component(
            name='vendor-test-package',
            version='1.2.3',
            purl=PackageURL.from_string('pkg:pypi/vendor-test-package@1.2.3'))
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.MANUAL_REVIEW, approval.decision)
        self.assertIsNone(approval.exemption)

    def test_conflicting_identifiers_require_manual_review(self) -> None:
        exemption = ComponentExemption(
            purl='pkg:pypi/vendor-test-package@1.2.3',
            cpe='cpe:2.3:a:vendor:vendor-test-package:1.2.3:*:*:*:*:*:*:*',
            version='1.2.3')
        component = Component(
            name='vendor-test-package',
            version='1.2.3',
            purl=PackageURL.from_string('pkg:pypi/vendor-test-package@1.2.3'),
            cpe='cpe:2.3:a:other:vendor-test-package:1.2.3:*:*:*:*:*:*:*')
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.MANUAL_REVIEW, approval.decision)

    def test_swid_identity_continuation(self) -> None:
        exemption = ComponentExemption(
            swid_tag_id='swid:acme:vendor-test-package:1.2.3',
            version='1.2.3')
        component = Component(
            name='vendor-test-package-build-variant',
            bom_ref='build-4715/ref',
            version='1.2.3',
            swid=Swid(tag_id='swid:acme:vendor-test-package:1.2.3', name='vendor-test-package'))
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.EXEMPT, approval.decision)

    def test_unrelated_component_enters_security_review(self) -> None:
        exemption = ComponentExemption(
            purl='pkg:pypi/vendor-test-package@1.2.3',
            version='1.2.3')
        component = Component(
            name='something-else',
            version='0.1.0',
            purl=PackageURL.from_string('pkg:pypi/something-else@0.1.0'))
        approval = ExemptionEvaluator((exemption,)).evaluate_component(component)
        self.assertIs(ApprovalDecision.SECURITY_REVIEW, approval.decision)

    def test_evaluate_bom_report_grouping(self) -> None:
        exemption = ComponentExemption(
            name='vendor-test-package',
            purl='pkg:pypi/vendor-test-package@1.2.3',
            version='1.2.3')
        exempted = Component(
            name='vendor-test-package-renamed',
            bom_ref='new-scheme/1',
            version='1.2.3',
            purl=PackageURL.from_string('pkg:pypi/vendor-test-package@1.2.3'))
        impostor = Component(
            name='vendor-test-package',
            bom_ref='new-scheme/2',
            version='1.2.3',
            purl=PackageURL.from_string('pkg:github/acme/vendor-test-package@1.2.3'))
        unknown = Component(
            name='vendor-test-package',
            bom_ref='new-scheme/3',
            version='1.2.3')
        bom = Bom(components=(exempted, impostor, unknown))
        report = ExemptionEvaluator((exemption,)).evaluate_bom(bom)
        self.assertEqual((exempted,), tuple(r.component for r in report.exempted))
        self.assertEqual((impostor,), tuple(r.component for r in report.security_review))
        self.assertEqual((unknown,), tuple(r.component for r in report.manual_review))
