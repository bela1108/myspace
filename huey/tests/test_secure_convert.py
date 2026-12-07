import unittest

from huey.contrib.secure_convert import ApprovalRegistry
from huey.contrib.secure_convert import authorization_digest
from huey.contrib.secure_convert import conversion_parameters
from huey.contrib.secure_convert import conversion_task
from huey.contrib.secure_convert import ConversionFailed
from huey.contrib.secure_convert import dispatch_conversion
from huey.contrib.secure_convert import explain_failure
from huey.contrib.secure_convert import FlakyConverter
from huey.contrib.secure_convert import normalize_params
from huey.contrib.secure_convert import SecureConversionHuey
from huey.contrib.secure_convert import SOURCE_APPROVAL
from huey.contrib.secure_convert import SOURCE_CONVERSION
from huey.tests.base import BaseTestCase


class TestAuthorizationDigest(unittest.TestCase):
    def test_normalization_is_canonical(self):
        params_a = {'document': 'a.pdf',
                    'options': {'format': 'pdf', 'dpi': 150,
                                'tags': ('x', 'y')}}
        params_b = {'options': {'tags': ['x', 'y'], 'dpi': 150,
                                'format': 'pdf'},
                    'document': 'a.pdf'}
        self.assertEqual(authorization_digest(params_a),
                         authorization_digest(params_b))

    def test_distinct_parameters_have_distinct_digests(self):
        base = {'document': 'a.pdf', 'options': {'format': 'pdf'}}
        changed = {'document': 'a.pdf', 'options': {'format': 'exe'}}
        other_doc = {'document': 'b.pdf', 'options': {'format': 'pdf'}}
        digest = authorization_digest(base)
        self.assertNotEqual(digest, authorization_digest(changed))
        self.assertNotEqual(digest, authorization_digest(other_doc))

    def test_normalize_params_handles_sets_and_tuples(self):
        normalized = normalize_params({'b': (2, 1), 'a': {'z', 'y'}})
        self.assertEqual(normalized, {'a': ['y', 'z'], 'b': [2, 1]})


class TestApprovalRegistry(unittest.TestCase):
    def setUp(self):
        super(TestApprovalRegistry, self).setUp()
        self.registry = ApprovalRegistry()
        self.digest = authorization_digest({'document': 'a.pdf'})

    def test_approve_mints_new_identity_and_generation(self):
        token1 = self.registry.approve(self.digest)
        token2 = self.registry.approve(self.digest)
        self.assertNotEqual(token1.token_id, token2.token_id)
        self.assertEqual((token1.generation, token2.generation), (1, 2))
        self.assertEqual(self.registry.current_generation(self.digest), 2)

    def test_attestation_reusable_conditions(self):
        token = self.registry.approve(self.digest)
        reusable = self.registry.attestation_reusable
        self.assertTrue(reusable(self.digest, 1, token.token_id))
        # Wrong digest, stale generation, unknown token: not reusable.
        self.assertFalse(reusable('other-digest', 1, token.token_id))
        self.assertFalse(reusable(self.digest, 2, token.token_id))
        self.assertFalse(reusable(self.digest, 1, 'no-such-token'))
        # Re-approval invalidates the previous token.
        self.registry.approve(self.digest)
        self.assertFalse(reusable(self.digest, 1, token.token_id))

    def test_revoke_invalidates_tokens(self):
        token = self.registry.approve(self.digest)
        self.registry.revoke(self.digest)
        self.assertFalse(self.registry.attestation_reusable(
            self.digest, token.generation, token.token_id))


class SecureConversionTestCase(BaseTestCase):
    def get_huey(self):
        return SecureConversionHuey(utc=False)

    def setUp(self):
        super(SecureConversionTestCase, self).setUp()
        self.registry = ApprovalRegistry()
        self.converter = FlakyConverter()
        self.convert = conversion_task(self.huey, self.registry,
                                       self.converter, retries=1)

    def approve(self, document, options, issued_by='admin'):
        digest = authorization_digest(conversion_parameters(document,
                                                            options))
        return digest, self.registry.approve(digest, issued_by=issued_by)

    def test_serialization_preserves_attestation(self):
        digest, token = self.approve('doc-a', {'format': 'pdf'})
        result = dispatch_conversion(self.convert, token, 'doc-a',
                                     {'format': 'pdf'})

        # The enqueued (serialized) message carries the normalized
        # authorization digest and the approval generation.
        task = self.huey.dequeue()
        self.assertEqual(task.kwargs['auth_digest'], digest)
        self.assertEqual(task.kwargs['approval_generation'], 1)
        self.assertEqual(task.kwargs['token_id'], token.token_id)

        # Round-tripping through the serializer preserves them verbatim.
        clone = self.huey.deserialize_task(self.huey.serialize_task(task))
        self.assertEqual(clone.kwargs['auth_digest'], digest)
        self.assertEqual(clone.kwargs['approval_generation'], 1)
        self.assertEqual(clone.kwargs['token_id'], token.token_id)

    def test_retry_reuses_attestation_when_params_unchanged(self):
        digest, token = self.approve('doc-a', {'format': 'pdf'})
        result = dispatch_conversion(self.convert, token, 'doc-a',
                                     {'format': 'pdf'})

        # First attempt: the fake conversion deliberately fails once.
        self.execute_next()
        self.assertEqual(self.converter.attempts['doc-a'], 1)
        self.assertEqual(self.huey.pending_count(), 1)

        # The retry scheduled by Huey preserves the digest and the
        # approval generation, so the attestation is still valid.
        task = self.huey.dequeue()
        self.assertEqual(task.kwargs['auth_digest'], digest)
        self.assertEqual(task.kwargs['approval_generation'],
                         token.generation)
        self.assertEqual(task.retries, 0)
        self.huey.execute(task)

        self.assertEqual(self.converter.attempts['doc-a'], 2)
        self.assertEqual(self.huey.get(result.id, peek=True), {
            'document': 'doc-a',
            'options': {'format': 'pdf'},
            'attempt': 2,
        })
        self.assertTrue(self.registry.pending() == [])
        self.assertTrue(explain_failure(self.huey, result.id) is None)

    def test_unapproved_document_waits_for_approval(self):
        # Admin approved one (failed) job for doc-a only.
        self.approve('doc-a', {'format': 'pdf'})
        token_a = self.registry.approve(authorization_digest(
            conversion_parameters('doc-a', {'format': 'pdf'})))

        # A conversion of a different file is dispatched with the
        # original approval token: it must not run.
        result = dispatch_conversion(self.convert, token_a, 'doc-b',
                                     {'format': 'pdf'})
        self.execute_next()

        self.assertNotIn('doc-b', self.converter.attempts)
        self.assertEqual(self.huey.pending_count(), 0)  # Not retried.

        # It is recorded as waiting for approval.
        pending = self.registry.pending()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]['task_id'], result.id)
        self.assertEqual(pending[0]['digest'], authorization_digest(
            conversion_parameters('doc-b', {'format': 'pdf'})))

        # The result store explains the failure came from approval.
        explanation = explain_failure(self.huey, result.id)
        self.assertEqual(explanation['source'], SOURCE_APPROVAL)
        self.assertEqual(explanation['metadata']['failure_source'],
                         SOURCE_APPROVAL)

        # The original token still cannot make it run, even directly.
        result2 = dispatch_conversion(self.convert, token_a, 'doc-b',
                                      {'format': 'pdf'})
        self.execute_next()
        self.assertNotIn('doc-b', self.converter.attempts)
        self.assertEqual(len(self.registry.pending()), 2)

    def test_manual_redispatch_uses_new_identity(self):
        self.approve('doc-a', {'format': 'pdf'})
        token_a = self.registry.approve(authorization_digest(
            conversion_parameters('doc-a', {'format': 'pdf'})))
        result = dispatch_conversion(self.convert, token_a, 'doc-b',
                                     {'format': 'pdf'})
        self.execute_next()
        self.assertNotIn('doc-b', self.converter.attempts)

        # Administrator approves the new digest: a fresh token with a new
        # identity is minted for the manual re-dispatch.
        digest_b, token_b = self.approve('doc-b', {'format': 'pdf'})
        self.assertNotEqual(token_b.token_id, token_a.token_id)
        self.assertEqual(token_b.digest, digest_b)

        redispatched = dispatch_conversion(self.convert, token_b, 'doc-b',
                                           {'format': 'pdf'})
        self.assertNotEqual(redispatched.id, result.id)
        self.execute_next()  # Flaky first attempt fails once.
        self.execute_next()  # Retry succeeds.
        self.assertEqual(self.converter.attempts['doc-b'], 2)
        self.assertEqual(
            self.huey.get(redispatched.id, peek=True)['document'], 'doc-b')

    def test_reapproval_invalidates_previous_token(self):
        digest, token1 = self.approve('doc-a', {'format': 'pdf'})
        # Admin re-approves the same digest: token1 is now stale.
        _, token2 = self.approve('doc-a', {'format': 'pdf'})
        self.assertEqual(token2.generation, token1.generation + 1)

        stale = dispatch_conversion(self.convert, token1, 'doc-a',
                                    {'format': 'pdf'})
        self.execute_next()
        self.assertNotIn('doc-a', self.converter.attempts)
        explanation = explain_failure(self.huey, stale.id)
        self.assertEqual(explanation['source'], SOURCE_APPROVAL)

        fresh = dispatch_conversion(self.convert, token2, 'doc-a',
                                    {'format': 'pdf'})
        self.execute_next()
        self.execute_next()
        self.assertEqual(self.converter.attempts['doc-a'], 2)
        self.assertTrue(explain_failure(self.huey, fresh.id) is None)

    def test_inflight_parameter_change_is_rejected(self):
        digest, token = self.approve('doc-a', {'format': 'pdf'})
        dispatch_conversion(self.convert, token, 'doc-a',
                            {'format': 'pdf'})

        # Tamper with the serialized message's parameters in flight.
        task = self.huey.dequeue()
        task.args = ('doc-a', {'format': 'exe'})
        self.huey.enqueue(task)
        result_id = task.id
        self.execute_next()

        self.assertNotIn('doc-a', self.converter.attempts)
        pending = self.registry.pending()
        self.assertEqual(len(pending), 1)
        self.assertIn('parameters changed', pending[0]['detail'])
        explanation = explain_failure(self.huey, result_id)
        self.assertEqual(explanation['source'], SOURCE_APPROVAL)
        metadata = explanation['metadata']
        self.assertEqual(metadata['approved_digest'], digest)
        self.assertNotEqual(metadata['digest'], digest)

    def test_conversion_failure_source_is_explainable(self):
        def always_fails(document, options):
            raise ConversionFailed('corrupt input', document=document)

        convert = conversion_task(self.huey, self.registry, always_fails,
                                  retries=0, name='convert_no_retry')
        _, token = self.approve('doc-a', {'format': 'pdf'})
        result = dispatch_conversion(convert, token, 'doc-a',
                                     {'format': 'pdf'})
        self.execute_next()

        explanation = explain_failure(self.huey, result.id)
        self.assertEqual(explanation['source'], SOURCE_CONVERSION)
        self.assertEqual(explanation['metadata']['error'], 'corrupt input')

