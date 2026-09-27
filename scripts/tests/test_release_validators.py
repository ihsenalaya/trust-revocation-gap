"""Regression checks for false passes in archival validation and experiment reads."""
import json
import pathlib
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import verify_result_statistics as results
from phase10 import analyze_termination_campaign as termination
from phase10 import run_digest_postcondition_experiment as runner


class ReleaseChecks(unittest.TestCase):
    def test_effect_size_preserves_direction(self):
        self.assertEqual(results.cliffs_delta([1, 2], [3, 4]), -1)
        self.assertEqual(results.cliffs_delta([3, 4], [1, 2]), 1)
        self.assertEqual(results.cliffs_delta([1, 2], [1, 2]), 0)

    def test_empty_dataset_is_failure(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'rows.jsonl'
            path.write_text('')
            with self.assertRaises(ValueError):
                results.load_rows(path)

    def test_duplicate_trials_are_not_valid_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'rows.jsonl'
            row = json.dumps({'run_id': 'same', 'status': 'ok'}) + '\n'
            path.write_text(row * 2)
            with self.assertRaises(ValueError):
                results.load_rows(path)

    def test_incomplete_supplement_is_not_silently_analyzed(self):
        rows = [{'rep': i, 'run_id': str(i), 'status': 'ok',
                 'termination_profile': 'default', 'campaign_id': termination.CAMPAIGN_ID} for i in range(29)]
        with patch.object(termination, 'load', return_value=rows):
            with self.assertRaises(ValueError):
                termination.build_summary()

    def test_api_failure_is_not_zero_pods(self):
        with patch.object(runner, 'run', return_value=types.SimpleNamespace(returncode=1, stderr='connection refused')):
            with self.assertRaises(RuntimeError):
                runner.list_pods('example')

    def test_corrupt_existing_jsonl_is_not_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'rows.jsonl'
            path.write_text('{broken\n')
            with self.assertRaises(ValueError):
                runner.load_existing(path)

    def test_initial_trust_timeout_fails_trial_setup(self):
        with patch.object(runner, 'http_post_local'), patch.object(runner, 'apply_yaml'), \
             patch.object(runner, 'run'), patch.object(runner, 'wait_for_available'), \
             patch.object(runner, 'wait_for_no_stale_terminating'), \
             patch.object(runner, 'poll_until', return_value=(None, None, None)):
            with self.assertRaisesRegex(RuntimeError, 'TRUSTED'):
                runner.prepare_trial('ata', 'workload', runner.TARGET_REF)


if __name__ == '__main__':
    unittest.main()
