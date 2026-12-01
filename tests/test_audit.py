#!/usr/bin/env python
# vim: set ai et ts=4 sts=4 sw=4:
"""Tests for the read-only certificate audit API.

The test certificates are derived from the checked-in keystore fixtures and
given synthetic serial numbers and validity windows.  Their signatures are not
re-created after these edits, which is deliberate: the audit layer reports
identity, provenance and validity metadata and does not claim to perform
signature-path validation.
"""

from __future__ import print_function

import datetime
import os
import unittest

from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ, useful
from pyasn1_modules import rfc2459

import jks
from . import expected


def _utc_time(value):
    return rfc2459.Time().setComponentByName(
        'utcTime', useful.UTCTime(value.strftime('%y%m%d%H%M%SZ')))


def make_certificate(template_der, serial, not_before, not_after, spki_from=None):
    """Create a certificate-shaped fixture with controlled validity metadata."""
    certificate, trailing = decoder.decode(template_der, asn1Spec=rfc2459.Certificate())
    if trailing:
        raise AssertionError('template certificate has trailing data')
    tbs = certificate['tbsCertificate']
    tbs['serialNumber'] = univ.Integer(serial)
    tbs['validity']['notBefore'] = _utc_time(not_before)
    tbs['validity']['notAfter'] = _utc_time(not_after)
    if spki_from is not None:
        source, _ = decoder.decode(spki_from, asn1Spec=rfc2459.Certificate())
        tbs['subjectPublicKeyInfo'] = source['tbsCertificate']['subjectPublicKeyInfo']
    return encoder.encode(certificate)


def dt(year, month=1, day=1):
    return datetime.datetime(year, month, day)


def jks_store(alias, certificate):
    return jks.KeyStore.new('jks', [jks.TrustedCertEntry.new(alias, certificate)])


def bks_store(alias, certificate):
    entry = jks.bks.BksTrustedCertEntry(type='X.509', cert=certificate, store_type='bks')
    return jks.BksKeyStore('bks', {alias: entry}, version=2)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.template = expected.RSA2048_3certs.certs[0]
        self.other_key_template = expected.RSA1024.certs[0]

    def test_parse_certificate_metadata(self):
        info = jks.parse_certificate(expected.RSA1024.certs[0])
        self.assertEqual(info.subject, 'CN=RSA1024')
        self.assertEqual(info.issuer, info.subject)
        self.assertEqual(info.algorithm, 'RSA')
        self.assertEqual(info.subject_public_key_info, expected.RSA1024.public_key)
        self.assertEqual(info.not_before, dt(2016, 5, 15) + datetime.timedelta(hours=18, minutes=51, seconds=1))
        self.assertTrue(info.is_valid_at(info.not_before))
        self.assertTrue(info.is_valid_at(info.not_after))
        self.assertFalse(info.is_valid_at(info.not_after + datetime.timedelta(seconds=1)))
        self.assertEqual(info.sha256_fingerprint, jks.parse_certificate(info.der).sha256_fingerprint)

    def test_same_subject_different_keys_stay_separate(self):
        first = make_certificate(self.template, 1, dt(2020), dt(2030))
        second = make_certificate(self.template, 2, dt(2020), dt(2030),
                                  spki_from=self.other_key_template)
        source = jks.StoreSource.from_store('archive', jks.KeyStore('jks', {
            'first': jks.TrustedCertEntry(alias='first', cert=first),
            'second': jks.TrustedCertEntry(alias='second', cert=second),
        }))

        report = jks.audit_keystores([source], at=dt(2026))
        first_info = jks.parse_certificate(first)
        second_info = jks.parse_certificate(second)

        self.assertEqual(first_info.subject, second_info.subject)
        self.assertNotEqual(first_info.key_id, second_info.key_id)
        self.assertEqual(len(report.groups), 2)
        self.assertEqual(len(report.groups_for_subject(first_info.subject)), 2)

    def test_shared_key_keeps_authorization_independent(self):
        certificate = make_certificate(self.template, 10, dt(2020), dt(2030))
        old = jks.StoreSource.from_store(
            'old-jks', jks_store('service', certificate), retired=True)
        new = jks.StoreSource.from_store(
            'new-bks', bks_store('service', certificate),
            approval_start=dt(2025), approval_end=dt(2027))

        report = jks.audit_keystores([old, new], at=dt(2026))
        self.assertEqual(len(report.groups), 1)
        group = report.groups[0]
        self.assertTrue(group.is_shared)
        self.assertEqual(group.sources, ['new-bks', 'old-jks'])
        self.assertEqual(group.status_by_source['old-jks'], ['retired'])
        self.assertEqual(group.status_by_source['new-bks'], ['active'])
        self.assertEqual(group.authorization_by_source['old-jks'], [False])
        self.assertEqual(group.authorization_by_source['new-bks'], [True])
        self.assertEqual(group.authorized_sources, ['new-bks'])
        self.assertFalse(group.is_retired)

    def test_continuous_switch_and_final_retirement(self):
        first = make_certificate(self.template, 20, dt(2020), dt(2024))
        second = make_certificate(self.template, 21, dt(2024), dt(2030))
        store = jks.KeyStore('jks', {
            'first': jks.TrustedCertEntry(alias='first', cert=first),
            'second': jks.TrustedCertEntry(alias='second', cert=second),
        })
        source = jks.StoreSource.from_store('archive', store)

        current = jks.audit_keystores([source], at=dt(2026))
        self.assertEqual(len(current.groups), 1)
        self.assertTrue(current.groups[0].is_contiguous)
        self.assertEqual(current.groups[0].gaps, [])
        self.assertFalse(current.groups[0].is_retired)
        self.assertEqual([r.status for r in current.registrations].count('active'), 1)

        retired = jks.audit_keystores([source], at=dt(2031))
        self.assertTrue(retired.groups[0].is_retired)
        self.assertEqual([r.status for r in retired.registrations], ['expired', 'expired'])

    def test_coverage_gap_is_reported(self):
        first = make_certificate(self.template, 30, dt(2020), dt(2022))
        second = make_certificate(self.template, 31, dt(2024), dt(2030))
        store = jks.KeyStore('jks', {
            'first': jks.TrustedCertEntry(alias='first', cert=first),
            'second': jks.TrustedCertEntry(alias='second', cert=second),
        })
        source = jks.StoreSource.from_store('archive', store)

        report = jks.audit_keystores([source], at=dt(2026))
        self.assertEqual(len(report.groups[0].gaps), 1)
        gap_start, gap_end = report.groups[0].gaps[0]
        self.assertEqual(gap_start, dt(2022))
        self.assertEqual(gap_end, dt(2024))
        self.assertEqual([f.code for f in report.findings], ['coverage_gap'])

    def test_approval_window_is_per_registration(self):
        certificate = make_certificate(self.template, 40, dt(2020), dt(2030))
        source = jks.StoreSource.from_store(
            'archive', jks_store('service', certificate),
            approval_start=dt(2020), approval_end=dt(2022))

        report = jks.audit_keystores([source], at=dt(2026))
        registration = report.registrations[0]
        self.assertTrue(registration.valid)
        self.assertFalse(registration.authorized)
        self.assertEqual(registration.status, 'unapproved')

    def test_invalid_certificate_is_reported_without_aborting(self):
        store = jks.KeyStore('jks', {
            'broken': jks.TrustedCertEntry(alias='broken', cert=b'not a certificate'),
        })
        source = jks.StoreSource.from_store('bad', store)

        report = jks.audit_keystores([source], at=dt(2026))
        self.assertEqual(len(report.groups), 0)
        self.assertEqual(report.registrations[0].status, 'invalid')
        self.assertIsNotNone(report.registrations[0].error)
        self.assertEqual([f.code for f in report.findings], ['invalid_certificate'])

    def test_audit_is_read_only(self):
        certificate = make_certificate(self.template, 50, dt(2020), dt(2030))
        store = jks_store('service', certificate)
        before_entries = list(store.entries.items())
        before_cert = store.entries['service'].cert
        source = jks.StoreSource.from_store('archive', store)

        jks.audit_keystores([source], at=dt(2026))
        self.assertEqual(list(store.entries.items()), before_entries)
        self.assertEqual(store.entries['service'].cert, before_cert)

    def test_report_is_json_friendly(self):
        certificate = make_certificate(self.template, 60, dt(2020), dt(2030))
        report = jks.audit_keystores([jks.StoreSource.from_store('archive', jks_store('service', certificate))],
                                     at=dt(2026))
        encoded = report.as_dict()
        self.assertEqual(encoded['audited_at'], '2026-01-01T00:00:00Z')
        self.assertEqual(encoded['groups'][0]['status_by_source']['archive'], ['active'])

    def test_bks_public_key_entry_joins_certificate_group(self):
        path = os.path.join(os.path.dirname(__file__), 'keystores', 'bks', 'christmas.bksv2')
        source = jks.StoreSource.from_file('archive', path, '12345678', store_type='bks',
                                           try_decrypt_keys=True)
        report = jks.audit_keystores([source], at='2017-01-01')

        entries = [(registration.alias, registration.entry_type)
                   for group in report.groups for registration in group.registrations]
        self.assertIn(('sealed_public_key', 'public_key'), entries)
        self.assertIn(('cert', 'trusted_certificate'), entries)
        public_key_group = [group for group in report.groups
                            if any(r.alias == 'sealed_public_key' for r in group.registrations)][0]
        self.assertIn('cert', [r.alias for r in public_key_group.registrations])
        self.assertEqual(public_key_group.status_by_source['archive'].count('active'), 3)
