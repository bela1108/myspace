# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import hashlib
import os
import random
import unittest
from datetime import datetime

from asn1crypto import x509, core, keys
from asn1crypto.util import timezone

from ._unittest_compat import patch

patch()


SEED_ENV_VAR = 'ASN1CRYPTO_TEST_ARCHIVE_SEED'


def _new_seed():
    override = os.environ.get(SEED_ENV_VAR)
    if override:
        return int(override, 0)
    return random.SystemRandom().getrandbits(64)


def _fingerprint(der_bytes):
    return hashlib.sha256(der_bytes).hexdigest()


def _build_certificate(common_name, organization, issuer_cn, serial_number, modulus):
    """
    Builds a static syntax stand-in for an ordinary public certificate. The
    signature is not real, but the structure parses exactly like a public
    certificate would.
    """

    public_key_info = keys.PublicKeyInfo({
        'algorithm': {'algorithm': 'rsa'},
        'public_key': keys.RSAPublicKey({
            'modulus': modulus,
            'public_exponent': 65537,
        }),
    })
    tbs_certificate = x509.TbsCertificate({
        'version': 'v3',
        'serial_number': serial_number,
        'signature': {'algorithm': 'sha256_rsa'},
        'issuer': x509.Name.build({'common_name': issuer_cn}),
        'validity': {
            'not_before': {'utc_time': datetime(2020, 1, 1, tzinfo=timezone.utc)},
            'not_after': {'utc_time': datetime(2040, 1, 1, tzinfo=timezone.utc)},
        },
        'subject': x509.Name.build({
            'common_name': common_name,
            'organization_name': organization,
        }),
        'subject_public_key_info': public_key_info,
    })
    certificate = x509.Certificate({
        'tbs_certificate': tbs_certificate,
        'signature_algorithm': {'algorithm': 'sha256_rsa'},
        'signature_value': core.OctetBitString(b'\x00' * 32),
    })
    return certificate.dump()


def _identity_of(der_bytes):
    """
    Parses a certificate to produce its full identity: display name, issuer,
    serial number and DER fingerprint.
    """

    cert = x509.Certificate.load(der_bytes)
    return {
        'display_name': cert.subject.native['common_name'],
        'issuer': cert.issuer.human_friendly,
        'serial_number': cert.serial_number,
        'fingerprint': _fingerprint(der_bytes),
    }


class CertificateArchiveTool(object):
    """
    Models the certificate archiving tool under audit: it parses each
    delivered object and signs off a receipt keyed by the short name parsed
    from it, so distinct certificates with the same name collide.
    """

    def __init__(self):
        self.receipts = []

    def receive(self, declared_source, delivery_id, der_bytes):
        cert = x509.Certificate.load(der_bytes)
        receipt = {
            'receipt_key': cert.subject.native['common_name'],
            'declared_source': declared_source,
            'delivery_id': delivery_id,
            'issuer': cert.issuer.human_friendly,
            'serial_number': cert.serial_number,
            'fingerprint': _fingerprint(der_bytes),
        }
        self.receipts.append(receipt)
        return receipt


class DisplayNameOnlyArchive(object):
    """
    In-memory stand-in that approves deliveries by display name only, used to
    demonstrate why name-based sign-off is not sufficient.
    """

    def __init__(self):
        self.approvals = []

    def review(self, delivery_id, der_bytes, expected_display_name):
        cert = x509.Certificate.load(der_bytes)
        if cert.subject.native['common_name'] != expected_display_name:
            return False
        self.approvals.append({
            'delivery_id': delivery_id,
            'fingerprint': _fingerprint(der_bytes),
        })
        return True


def verify_receipts_against_manifest(receipts, manifest):
    """
    Audits the official receipts of the archiving tool against an independent
    manifest of full identities. Only receipts whose complete identity truly
    matches the manifest entry for their claimed delivery identity are
    accepted. Duplicate material is counted as the same evidence, keyed by
    fingerprint.

    :return:
        A tuple of (accepted, rejected) where accepted maps a delivery
        identity to the set of accepted fingerprints, and rejected is a list
        of the receipts that did not truly match
    """

    accepted = {}
    rejected = []
    for receipt in receipts:
        entry = manifest.get(receipt['delivery_id'])
        identity = {
            'display_name': receipt['receipt_key'],
            'issuer': receipt['issuer'],
            'serial_number': receipt['serial_number'],
            'fingerprint': receipt['fingerprint'],
        }
        if entry is not None and identity == entry:
            accepted.setdefault(receipt['delivery_id'], set()).add(receipt['fingerprint'])
        else:
            rejected.append(receipt)
    return accepted, rejected


class _ArchiveScenario(object):
    """
    A randomized archiving sample: deliveries of genuine certificates,
    same-name impostors and duplicates are shuffled into a random archive
    order, assigned random declared sources, and a random delivery identity
    is designated as the one the test audits. The full sample and the
    resulting approval records are rendered into a report so a failure can
    be replayed and inspected.
    """

    SOURCES = ('partner-north', 'partner-south', 'internal-mirror')

    def __init__(self, seed):
        self.seed = seed
        rng = random.Random(seed)

        genuine = {
            'delivery-vault': _build_certificate(
                'vault.internal.example', 'Operations', 'Root CA Alpha', 0x1001, 0xA11CE001),
            'delivery-backup': _build_certificate(
                'backup.internal.example', 'Operations', 'Root CA Alpha', 0x1002, 0xA11CE002),
        }
        impostor = {
            'delivery-vault': _build_certificate(
                'vault.internal.example', 'Operations', 'Root CA Beta', 0x9001, 0xBADCA7E1),
            'delivery-backup': _build_certificate(
                'backup.internal.example', 'Operations', 'Root CA Gamma', 0x9002, 0xBADCA7E2),
        }

        # The independent manifest of full identities, built by the test
        # itself rather than by the archiving tool
        self.manifest = {}
        for delivery_id in sorted(genuine):
            self.manifest[delivery_id] = _identity_of(genuine[delivery_id])

        self.deliveries = [
            {'role': 'genuine', 'delivery_id': 'delivery-vault', 'der': genuine['delivery-vault']},
            {'role': 'duplicate', 'delivery_id': 'delivery-vault', 'der': genuine['delivery-vault']},
            {'role': 'impostor', 'delivery_id': 'delivery-vault', 'der': impostor['delivery-vault']},
            {'role': 'genuine', 'delivery_id': 'delivery-backup', 'der': genuine['delivery-backup']},
            {'role': 'impostor', 'delivery_id': 'delivery-backup', 'der': impostor['delivery-backup']},
        ]
        rng.shuffle(self.deliveries)
        for delivery in self.deliveries:
            delivery['declared_source'] = rng.choice(self.SOURCES)
            delivery['fingerprint'] = _fingerprint(delivery['der'])

        self.target_delivery_id = rng.choice(sorted(self.manifest))

        self.archive_tool = CertificateArchiveTool()
        for delivery in self.deliveries:
            delivery['receipt'] = self.archive_tool.receive(
                delivery['declared_source'],
                delivery['delivery_id'],
                delivery['der']
            )
        self.receipts = self.archive_tool.receipts

        self.accepted, self.rejected = verify_receipts_against_manifest(self.receipts, self.manifest)

        self.stand_in = DisplayNameOnlyArchive()
        for delivery in self.deliveries:
            expected = self.manifest[delivery['delivery_id']]['display_name']
            delivery['naive_approved'] = self.stand_in.review(
                delivery['delivery_id'],
                delivery['der'],
                expected
            )

        self.report = self._build_report()

    def deliveries_for(self, role, delivery_id):
        return [
            d for d in self.deliveries
            if d['role'] == role and d['delivery_id'] == delivery_id
        ]

    def _build_report(self):
        lines = [
            'archive audit sample',
            'seed: {0} (replay with {1}={0})'.format(self.seed, SEED_ENV_VAR),
            'target delivery identity: {0}'.format(self.target_delivery_id),
            'delivery plan (archive order):',
        ]
        for index, delivery in enumerate(self.deliveries):
            lines.append(
                '  #{index} role={role} source={source} delivery_id={delivery_id} '
                'sha256={fingerprint}'.format(
                    index=index,
                    role=delivery['role'],
                    source=delivery['declared_source'],
                    delivery_id=delivery['delivery_id'],
                    fingerprint=delivery['fingerprint'],
                )
            )
        lines.append('archive tool receipts (approval records):')
        for receipt in self.receipts:
            lines.append(
                '  receipt_key={receipt_key} source={declared_source} '
                'delivery_id={delivery_id} issuer={issuer} '
                'serial={serial_number} sha256={fingerprint}'.format(**receipt)
            )
        lines.append('accepted evidence:')
        for delivery_id in sorted(self.accepted):
            lines.append('  {0}: {1}'.format(delivery_id, sorted(self.accepted[delivery_id])))
        lines.append('rejected receipts:')
        for receipt in self.rejected:
            lines.append(
                '  delivery_id={delivery_id} sha256={fingerprint}'.format(**receipt))
        lines.append('display-name-only stand-in approvals:')
        for approval in self.stand_in.approvals:
            lines.append(
                '  delivery_id={delivery_id} sha256={fingerprint}'.format(**approval))
        return '\n'.join(lines)


class CertArchiveTests(unittest.TestCase):

    def test_receipt_keys_collide_for_distinct_certificates(self):
        scenario = _ArchiveScenario(_new_seed())
        for delivery_id in sorted(scenario.manifest):
            genuine = scenario.deliveries_for('genuine', delivery_id)[0]
            impostor = scenario.deliveries_for('impostor', delivery_id)[0]
            self.assertEqual(
                genuine['receipt']['receipt_key'],
                impostor['receipt']['receipt_key'],
                msg=scenario.report
            )
            self.assertNotEqual(
                genuine['fingerprint'],
                impostor['fingerprint'],
                msg=scenario.report
            )

    def test_manifest_audit_accepts_only_true_matches(self):
        scenario = _ArchiveScenario(_new_seed())

        self.assertEqual(
            set(scenario.manifest),
            set(scenario.accepted),
            msg=scenario.report
        )
        for delivery_id, entry in scenario.manifest.items():
            self.assertEqual(
                {entry['fingerprint']},
                scenario.accepted[delivery_id],
                msg=scenario.report
            )

        vault_duplicates = scenario.deliveries_for('duplicate', 'delivery-vault')
        self.assertEqual(1, len(vault_duplicates), msg=scenario.report)
        vault_receipts = [
            r for r in scenario.receipts
            if r['fingerprint'] == scenario.manifest['delivery-vault']['fingerprint']
        ]
        self.assertEqual(2, len(vault_receipts), msg=scenario.report)
        self.assertEqual(
            1,
            len(scenario.accepted['delivery-vault']),
            msg=scenario.report
        )

        impostor_fingerprints = set(
            d['fingerprint'] for d in scenario.deliveries if d['role'] == 'impostor'
        )
        self.assertEqual(
            impostor_fingerprints,
            set(r['fingerprint'] for r in scenario.rejected),
            msg=scenario.report
        )

        target = scenario.target_delivery_id
        self.assertEqual(
            {scenario.manifest[target]['fingerprint']},
            scenario.accepted[target],
            msg=scenario.report
        )

    def test_display_name_only_stand_in_approves_impostors(self):
        scenario = _ArchiveScenario(_new_seed())

        impostor_fingerprints = set(
            d['fingerprint'] for d in scenario.deliveries if d['role'] == 'impostor'
        )
        naive_fingerprints = set(a['fingerprint'] for a in scenario.stand_in.approvals)
        self.assertTrue(
            impostor_fingerprints <= naive_fingerprints,
            msg=scenario.report
        )

        rejected_fingerprints = set(r['fingerprint'] for r in scenario.rejected)
        self.assertTrue(
            impostor_fingerprints <= rejected_fingerprints,
            msg=scenario.report
        )
        for delivery_id, fingerprints in scenario.accepted.items():
            self.assertTrue(
                fingerprints.isdisjoint(impostor_fingerprints),
                msg=scenario.report
            )
