""" tests for batch detached-signature verification """
import warnings

import pytest

from pgpy import PGPKey
from pgpy import PGPUID
from pgpy.constants import HashAlgorithm
from pgpy.constants import KeyFlags
from pgpy.constants import PubKeyAlgorithm
from pgpy.errors import PGPError
from pgpy.types import BatchVerificationStatus
from pgpy.types import verify_manifests


def _signing_key(uid):
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(
        PGPUID.new(uid),
        usage={KeyFlags.Certify, KeyFlags.Sign},
        hashes=[HashAlgorithm.SHA256]
    )
    return key


def test_batch_verify_reports_crossed_signature_without_losing_other_evidence():
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
    alpha_key = _signing_key('Alpha Release')
    beta_key = _signing_key('Beta Release')
    alpha_pub = alpha_key.pubkey
    beta_pub = beta_key.pubkey

    alpha_files = {
        'alpha-one.txt': 'alpha one',
        'alpha-two.txt': 'alpha two',
        'alpha-three.txt': 'alpha three'
    }
    beta_files = {
        'beta-one.txt': 'beta one',
        'beta-two.txt': 'beta two',
        'beta-three.txt': 'beta three'
    }

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        alpha_sigs = {name: alpha_key.sign(content) for name, content in alpha_files.items()}
        beta_sigs = {name: beta_key.sign(content) for name, content in beta_files.items()}

    manifest = {
        'alpha': {
            'release/path/alpha-one.txt': (alpha_files['alpha-one.txt'], alpha_sigs['alpha-one.txt']),
            'alpha-two.txt': (alpha_files['alpha-two.txt'], beta_sigs['beta-two.txt']),
            'alpha-three.txt': {'subject': alpha_files['alpha-three.txt'], 'signature': None}
        },
        'beta': {
            'beta-one.txt': (beta_files['beta-one.txt'], beta_sigs['beta-one.txt']),
            'beta-two.txt': (beta_files['beta-two.txt'], alpha_sigs['alpha-two.txt']),
            'beta-three.txt': {'content': beta_files['beta-three.txt'], 'signature': None}
        }
    }

    report = alpha_key.batch_verify(manifest, {'alpha': alpha_pub, 'beta': beta_pub})

    assert not report
    assert report['alpha'].key is alpha_pub
    assert report['beta'].key is beta_pub

    statuses = {result.release: {} for result in report.files}
    for result in report.files:
        statuses[result.release][result.filename] = result.status

    assert statuses == {
        'alpha': {
            'alpha-one.txt': BatchVerificationStatus.Accepted,
            'alpha-two.txt': BatchVerificationStatus.InsufficientEvidence,
            'alpha-three.txt': BatchVerificationStatus.MissingSignature
        },
        'beta': {
            'beta-one.txt': BatchVerificationStatus.Accepted,
            'beta-two.txt': BatchVerificationStatus.InsufficientEvidence,
            'beta-three.txt': BatchVerificationStatus.MissingSignature
        }
    }

    accepted = {result.filename for result in report.accepted}
    assert accepted == {'alpha-one.txt', 'beta-one.txt'}
    assert {result.filename for result in report.missing_signatures} == {'alpha-three.txt', 'beta-three.txt'}
    assert {result.filename for result in report.insufficient_evidence} == {'alpha-two.txt', 'beta-two.txt'}

    for result in report.accepted:
        assert result.evidence is not None
        assert result.error is None
        assert result.signature in result.evidence

    for result in report.insufficient_evidence:
        assert result.evidence is None
        assert isinstance(result.error, PGPError)

    for result in report.missing_signatures:
        assert result.evidence is None
        assert result.error is None


def test_verify_manifest_reports_missing_and_preserves_valid_evidence():
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        key = _signing_key('Single Release')
        valid_signature = key.sign('signed file')

    report = key.pubkey.verify_manifest('release', {
        'signed.txt': ('signed file', valid_signature),
        'unsigned.txt': ('unsigned file', None)
    })

    assert not report
    assert [result.filename for result in report.files] == ['signed.txt', 'unsigned.txt']
    assert report['release'].files[0].status is BatchVerificationStatus.Accepted
    assert report['release'].files[0].evidence
    assert report['release'].files[1].status is BatchVerificationStatus.MissingSignature


def test_verify_manifest_reports_wrong_subject_as_insufficient_evidence():
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        key = _signing_key('Mismatched Subject')
        signature = key.sign('original file')

    report = key.pubkey.verify_manifest('release', {
        'file.txt': ('different file', signature)
    })

    result = report['release'].files[0]
    assert result.status is BatchVerificationStatus.InsufficientEvidence
    assert result.evidence is not None
    assert not result.evidence
    assert result.error is None


def test_verify_manifest_uses_short_file_names_and_accepts_empty_release():
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        key = _signing_key('Short Names')
        signature = key.sign('nested file')

    report = key.pubkey.verify_manifest('release', {
        'release/path/short.txt': ('nested file', signature)
    })

    assert report
    assert report['release'].files[0].filename == 'short.txt'

    empty_report = key.pubkey.verify_manifest('empty', {})
    assert empty_report
    assert len(empty_report) == 0


def test_verify_manifest_rejects_invalid_manifest_shapes():
    key = _signing_key('Shape Checks')

    with pytest.raises(TypeError):
        key.pubkey.batch_verify([])

    with pytest.raises(TypeError):
        key.pubkey.batch_verify({'release': []})

    with pytest.raises(TypeError):
        key.pubkey.verify_manifest('release', {'file.txt': 'not an entry'})


def test_verify_manifests_accepts_per_release_keys():
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        first_key = _signing_key('First Alias')
        second_key = _signing_key('Second Alias')
        signatures = {
            'first': first_key.sign('first file'),
            'second': second_key.sign('second file')
        }

    report = verify_manifests({
        'first': {'first.txt': ('first file', signatures['first'])},
        'second': {'second.txt': ('second file', signatures['second'])}
    }, {
        'first': first_key.pubkey,
        'second': second_key.pubkey
    })

    assert report
    assert len(list(report.accepted)) == 2
    assert first_key.pubkey.verify_manifests({
        'first': {'first.txt': ('first file', signatures['first'])}
    })
