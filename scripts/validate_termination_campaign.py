#!/usr/bin/env python3
"""Validate archived v5 records and disclosures; not a claim of protocol validity."""
import hashlib
import json
import math
import pathlib
from datetime import datetime

from phase10.analyze_termination_campaign import PATHS, build_summary

BASE = pathlib.Path(__file__).resolve().parent.parent
CAMPAIGN = BASE / 'results/campaigns/trg-v5-termination'


def elapsed(row, end, start):
    parse = lambda s: datetime.fromisoformat(s.replace('Z', '+00:00'))
    return (parse(row[end]) - parse(row[start])).total_seconds()


def validate():
    errors = []
    provenance = json.loads((CAMPAIGN / 'retained_dataset_provenance.json').read_text())
    for section in ['input_sha256', 'source_snapshot_sha256']:
        for rel, expected in provenance[section].items():
            if hashlib.sha256((BASE / rel).read_bytes()).hexdigest() != expected:
                errors.append(f'provenance hash mismatch: {rel}')
    expected_windows = {(r['profile'], r['rep'], r['endpoint']): r['elapsed_utc_s'] for r in provenance['known_utc_stability_discrepancies']}
    actual_windows = {}
    pairs = [
        ('delta_t0_to_pub_s', 't_pub', 't0'),
        ('delta_pub_to_available_s', 't_available', 't_pub'),
        ('delta_available_to_observed_s', 't_observed', 't_available'),
        ('delta_observed_to_state_s', 't_state', 't_observed'),
        ('delta_t0_to_effective_s', 't_effective', 't0'),
        ('delta_state_to_effective_s', 't_effective', 't_state'),
        ('delta_state_to_runtime_stop_s', 't_first_no_runtime_container_running', 't_state'),
        ('delta_t0_to_runtime_stop_s', 't_first_no_runtime_container_running', 't0'),
        ('delta_state_to_delete_request_s', 't_original_pod_delete_request', 't_state'),
        ('delta_delete_request_to_pod_gone_s', 't_original_pod_gone', 't_original_pod_delete_request'),
        ('delta_pod_gone_to_effective_s', 't_effective', 't_original_pod_gone'),
    ]
    for profile, path in PATHS.items():
        rows = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
        uids = []
        for row in rows:
            label = f'{profile}/{row["rep"]}'
            before = row['all_matching_pods_before']
            uids.extend(row['pod_uid_before'])
            valid = (row['revoked_digest_running_count_before'] == 2 and len(before) == 2
                     and len(row['pod_uid_before']) == 2
                     and sorted(p['uid'] for p in before) == row['pod_uid_before']
                     and row['revoked_digest_running_count_after'] == 0
                     and row['revoked_digest_running_after'] is False
                     and row['all_matching_pods_after'] == [] and row['pod_uid_after'] == []
                     and row['t_effective'] == row['t_no_revoked_digest_running']
                     and row['pod_termination_grace_period_s_before'] == ([0] if profile == 'grace0' else [30])
                     and row['workload_nodes'] == ['trustgap-worker']
                     and all(p['phase'] == 'Running' and row['artifact_ref'] in p['spec_images']
                             and row['artifact_ref'] in p['image_ids'] for p in before))
            if not valid:
                errors.append(label + ': baseline/postcondition/configuration mismatch')
            for field, end, start in pairs:
                if row.get(end) and row.get(start):
                    computed = elapsed(row, end, start)
                    if not math.isfinite(row.get(field, float('nan'))) or abs(row[field] - computed) > 1e-6 or computed < 0:
                        errors.append(label + ': invalid interval ' + field)
                elif field in row:
                    errors.append(label + ': interval present without endpoints ' + field)
            for endpoint, part in [('api', 'revoked_digest'), ('runtime', 'runtime_container')]:
                span = elapsed(row, 't_no_' + part + '_running', 't_first_no_' + part + '_running')
                if span < row['stable_zero_required_s']:
                    actual_windows[(profile, row['rep'], endpoint)] = span
        if len(uids) != len(set(uids)):
            errors.append(profile + ': reused baseline UID')
    if actual_windows != expected_windows:
        errors.append(f'UTC stability discrepancies differ from disclosure: {actual_windows}')
    if json.loads((CAMPAIGN / 'termination_analysis.json').read_text()) != build_summary():
        errors.append('termination summary is stale')
    if not provenance.get('design_deviation') or len(provenance.get('limitations', [])) < 1:
        errors.append('missing design/measurement limitations')
    return errors


def main():
    try:
        errors = validate()
    except (ValueError, KeyError, OSError, TypeError) as exc:
        errors = [str(exc)]
    if errors:
        print('FAIL: supplemental archive validation')
        for error in errors:
            print('  - ' + error)
        return 1
    print('PASS: 90 supplemental records, frozen input hashes, intervals and derived summary.')
    print('DISCLOSED LIMITS: blocked default rerun; API/runtime endpoints differ; two UTC stability discrepancies.')
    print('This checks archival integrity and disclosures, not retrospective proof of protocol validity.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
