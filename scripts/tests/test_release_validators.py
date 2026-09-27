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
import verify_table_numbers as tables
from phase10 import analyze_termination_campaign as termination
from phase10 import run_digest_postcondition_experiment as runner


class ReleaseChecks(unittest.TestCase):
    def test_rounding_is_display_precision_not_five_percent(self):
        failures = []
        tables.compare_values('collector', '6.12', [6.11496982734], failures)
        self.assertTrue(failures)
        failures = []
        tables.compare_values('collector', '6.11', [6.11496982734], failures)
        self.assertFalse(failures)

    def test_scientific_notation_and_negative_effects(self):
        failures = []
        tables.compare_values('H1', r'$1.1\times10^{-6}$; $-0.244$', [1.0510608776e-6, -0.244444], failures)
        self.assertFalse(failures)

    def test_number_elsewhere_cannot_hide_wrong_table_cell(self):
        tex = r'Correct prose 37.886. \begin{table}\label{tab:e2e}\midrule TRG & total & 99.000 \\ \bottomrule\end{table}'
        row = tables.table_rows(tex, 'tab:e2e')[0]
        failures = []
        tables.compare_values('TRG', row[2], [37.886], failures)
        self.assertTrue(failures)

    def test_missing_table_is_failure(self):
        with self.assertRaises(ValueError):
            tables.table_rows('37.886', 'tab:e2e')

    def test_duplicate_trials_are_not_valid_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'rows.jsonl'
            row = json.dumps({'run_id': 'same', 'status': 'ok'}) + '\n'
            path.write_text(row * 2)
            with self.assertRaises(ValueError):
                tables.load_rows(path)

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
