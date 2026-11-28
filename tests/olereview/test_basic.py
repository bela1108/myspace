"""Tests for static review records."""

import json
import os
import shutil
import tempfile
import unittest

from oletools.olereview import (AmbiguousTarget, ReviewError, ReviewStore,
                                SCHEMA, file_identity)
from tests.test_utils import DATA_BASE_DIR
from tests.test_utils.utils import call_and_capture


WORD97_DOC = os.path.join(DATA_BASE_DIR, 'msodde', 'harmless-clean.doc')
WORD2007_DOC = os.path.join(DATA_BASE_DIR, 'msodde', 'harmless-clean.docx')
EXCEL_XLSX = os.path.join(DATA_BASE_DIR, 'oleobj', 'embedded-simple-2007.xlsx')


class TestReviewStore(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix='olereview-test-')
        self.store_path = os.path.join(self.temp_dir, 'store')
        self.store = ReviewStore(self.store_path)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_sources_are_stored_separately(self):
        result = self.store.add_review(WORD97_DOC, reviewer='analyst',
                                       note='first static check')
        digest = result['digest']
        file_dir = os.path.join(self.store_path, 'files', digest)
        review_id = result['review_id']

        self.assertTrue(os.path.exists(os.path.join(file_dir, 'type_inference',
                                                    review_id + '.json')))
        self.assertTrue(os.path.exists(os.path.join(file_dir, 'container',
                                                    review_id + '.json')))
        self.assertTrue(os.path.exists(os.path.join(file_dir, 'reviews',
                                                    review_id + '.json')))

        record = self.store.get_file(digest)
        self.assertEqual(record['schema'], SCHEMA)
        self.assertEqual(len(record['reviews']), 1)
        self.assertEqual(record['reviews'][0]['type_inference']['source'], 'ftguess')
        self.assertEqual(record['reviews'][0]['container']['source'], 'olefile')
        self.assertEqual(record['reviews'][0]['type_inference']['format_name'],
                         'MS Word 97 Document')
        self.assertGreater(record['reviews'][0]['container']['stream_count'], 0)
        self.assertIsNone(record['decision'])
        self.assertEqual(self.store.resolve(review_id), digest)
        self.assertEqual(self.store.resolve(digest[:12]), digest)

    def test_manual_decision_does_not_modify_observations(self):
        result = self.store.add_review(WORD97_DOC, reviewer='analyst')
        before = self.store.get_file(result['digest'])

        decision = self.store.add_decision(
            result['digest'], 'benign', 'none', 'reviewer',
            rationale='ordinary Word document; no macro storage')
        after = self.store.get_file(result['digest'])

        self.assertEqual(decision['source'], 'manual')
        self.assertEqual(self.store.resolve(decision['decision_id']), result['digest'])
        self.assertEqual(after['decision']['decision_id'], decision['decision_id'])
        self.assertEqual(len(after['decision_history']), 1)
        self.assertEqual(before['reviews'], after['reviews'])
        self.assertEqual(after['reviews'][0]['type_inference']['format_name'],
                         'MS Word 97 Document')

    def test_two_reviews_of_one_file(self):
        first = self.store.add_review(WORD97_DOC, reviewer='analyst')
        second = self.store.add_review(WORD97_DOC, reviewer='analyst')
        self.assertEqual(first['digest'], second['digest'])
        self.assertNotEqual(first['review_id'], second['review_id'])

        record = self.store.get_file(first['digest'])
        self.assertEqual(len(record['reviews']), 2)
        # The same path is recorded once even after a second review.
        self.assertEqual(len(record['names']), 1)

    def test_same_name_different_content(self):
        dir_a = os.path.join(self.temp_dir, 'a')
        dir_b = os.path.join(self.temp_dir, 'b')
        os.makedirs(dir_a)
        os.makedirs(dir_b)
        path_a = os.path.join(dir_a, 'attachment.doc')
        path_b = os.path.join(dir_b, 'attachment.doc')
        shutil.copy2(WORD97_DOC, path_a)
        shutil.copy2(WORD2007_DOC, path_b)

        result_a = self.store.add_review(path_a)
        result_b = self.store.add_review(path_b)
        self.assertNotEqual(result_a['digest'], result_b['digest'])
        self.assertEqual(result_a['digest'], file_identity(WORD97_DOC)['digest'])

        with self.assertRaises(AmbiguousTarget):
            self.store.resolve('attachment.doc')

        record_a = self.store.get_file(path_a)
        record_b = self.store.get_file(path_b)
        self.assertEqual(record_a['names'][0]['name'], 'attachment.doc')
        self.assertEqual(record_b['names'][0]['name'], 'attachment.doc')
        self.assertEqual(record_a['reviews'][0]['type_inference']['format_name'],
                         'MS Word 97 Document')
        self.assertEqual(record_b['reviews'][0]['type_inference']['format_name'],
                         'MS Word 2007+ Document')
        self.assertTrue(record_a['reviews'][0]['type_inference']['extension_matches'])
        self.assertFalse(record_b['reviews'][0]['type_inference']['extension_matches'])

        matches = self.store.list_files(name='attachment.doc')
        self.assertEqual(len(matches), 2)

        decision_a = self.store.add_decision(result_a['digest'], 'benign', 'none', 'alice')
        decision_b = self.store.add_decision(result_b['digest'], 'suspicious', 'low', 'bob')
        self.assertEqual(self.store.get_file(result_a['digest'])['decision']['decision_id'],
                         decision_a['decision_id'])
        self.assertEqual(self.store.get_file(result_b['digest'])['decision']['decision_id'],
                         decision_b['decision_id'])

    def test_office_openxml_container(self):
        result = self.store.add_review(EXCEL_XLSX)
        type_observation = result['type_inference']
        container = result['container']
        self.assertEqual(type_observation['container'], 'OpenXML')
        self.assertEqual(type_observation['format_name'], 'MS Excel 2007+ Workbook')
        self.assertEqual(container['container'], 'OpenXML')
        self.assertEqual(container['byte_container'], 'Zip')
        self.assertGreater(container['zip_entry_count'], 0)
        self.assertFalse(container['has_vba'])

    def test_decision_validation(self):
        result = self.store.add_review(WORD97_DOC)
        with self.assertRaises(ReviewError):
            self.store.add_decision(result['digest'], 'clean', 'none', 'alice')
        with self.assertRaises(ReviewError):
            self.store.add_decision(result['digest'], 'benign', 'none', '')

    def test_export_contains_sources_and_decisions(self):
        result = self.store.add_review(WORD97_DOC, reviewer='analyst')
        self.store.add_decision(result['digest'], 'benign', 'none', 'reviewer',
                                rationale='checked container and metadata')
        exported = self.store.export()
        self.assertEqual(exported['schema'], SCHEMA)
        self.assertEqual(len(exported['files']), 1)
        entry = exported['files'][0]
        self.assertEqual(entry['reviews'][0]['type_inference']['record_type'],
                         'type_inference')
        self.assertEqual(entry['reviews'][0]['container']['record_type'], 'container')
        self.assertEqual(entry['decision']['record_type'], 'manual_decision')
        self.assertEqual(entry['decision']['verdict'], 'benign')


class TestReviewCli(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix='olereview-cli-test-')
        self.store_path = os.path.join(self.temp_dir, 'store')

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_review_show_and_decide(self):
        output, code = call_and_capture(
            'oletools.olereview',
            ['review', WORD97_DOC, '--store', self.store_path, '--json'])
        self.assertEqual(code, 0)
        review_data = json.loads(output)
        digest = review_data['reviews'][0]['digest']

        output, code = call_and_capture(
            'oletools.olereview',
            ['decide', digest, '--verdict', 'benign', '--risk', 'none',
             '--reviewer', 'alice', '--rationale', 'ordinary Word file',
             '--store', self.store_path])
        self.assertEqual(code, 0)
        self.assertIn('Recorded manual decision', output)

        output, code = call_and_capture(
            'oletools.olereview',
            ['show', digest, '--store', self.store_path])
        self.assertEqual(code, 0)
        self.assertIn('Tool observations', output)
        self.assertIn('[type_inference -> ftguess]', output)
        self.assertIn('[container -> olefile]', output)
        self.assertIn('Confirmed conclusions (manual decision source)', output)
        self.assertIn('verdict: benign', output)
        self.assertIn('risk: none', output)

    def test_csv_export(self):
        call_and_capture('oletools.olereview',
                         ['review', WORD97_DOC, '--store', self.store_path])
        output, code = call_and_capture(
            'oletools.olereview',
            ['export', '--format', 'csv', '--store', self.store_path])
        self.assertEqual(code, 0)
        header = output.splitlines()[0]
        self.assertIn('sha256', header)
        self.assertIn('type_source', header)
        self.assertIn('verdict', header)


if __name__ == '__main__':
    unittest.main()
