#!/usr/bin/env python3
"""End-to-end acceptance scenario for detect-secrets file-evidence binding.

Reproduces the queue workflow: approve an approved directory list (file objects
pinned by SHA-256), scan the approved tree, switch the workspace to another
commit containing replacement / equal-content copy / rename drift cases, then
bind, decide rescan need, reconcile observations and emit a report keyed by
the approved file objects with per-finding scan attribution.

Only harmless, obviously-fake placeholder key IDs are used; no real secrets
and no network access are involved.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from detect_secrets.core import evidence  # noqa: E402
from detect_secrets.core.potential_secret import PotentialSecret  # noqa: E402
from detect_secrets.settings import transient_settings  # noqa: E402


APPROVED_KEY = 'AKIAIOSFODNN7EXAMPLE'
SWITCHED_KEY = 'AKIATESTPLACEHOLDER0'
COPY_KEY = 'AKIAEXAMPLECOPY00000'
RENAME_KEY = 'AKIARENAMEME00000000'
NEW_KEY = 'AKIANEWCOMMITPLACEH0'
PLACEHOLDERS = (APPROVED_KEY, SWITCHED_KEY, COPY_KEY, RENAME_KEY, NEW_KEY)


class CheckRecorder:
    def __init__(self) -> None:
        self.checks = []

    def check(self, name, condition, detail=''):
        ok = bool(condition)
        self.checks.append((name, ok, detail))
        verdict = 'PASS' if ok else 'FAIL'
        line = f'[{verdict}] {name}'
        if detail:
            line += f' :: {detail}'
        print(line)
        return ok

    @property
    def failed(self):
        return [item for item in self.checks if not item[1]]


def write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding='utf-8')


def build_approved_tree(repo: Path) -> None:
    write_file(repo / 'config' / 'settings.env', f'aws_key = {APPROVED_KEY}\n')
    write_file(repo / 'lib' / 'shared.txt', f'token = {COPY_KEY}\n')
    write_file(repo / 'old' / 'legacy.txt', f'token = {RENAME_KEY}\n')


def build_switched_tree(repo: Path) -> None:
    write_file(repo / 'config' / 'settings.env', f'aws_key = {SWITCHED_KEY}\n')
    write_file(repo / 'lib' / 'shared.copy.txt', f'token = {COPY_KEY}\n')
    (repo / 'renamed').mkdir(parents=True, exist_ok=True)
    shutil.move(str(repo / 'old' / 'legacy.txt'), str(repo / 'renamed' / 'legacy-moved.txt'))
    write_file(repo / 'new' / 'extra.txt', f'token = {NEW_KEY}\n')


def run_git(repo: Path, env: dict, *arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ['git', '-C', str(repo), *arguments],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )


def hash_of(value: str) -> str:
    return PotentialSecret.hash_secret(value)


def write_verification(path: Path, recorder: CheckRecorder, workflow, data: dict,
                       approved_revision: str, switched_revision: str) -> None:
    lines = [
        '# Evidence binding scenario verification',
        '',
        f'- Approved revision: {approved_revision[:12]}',
        f'- Switched revision: {switched_revision[:12]}',
        f'- Approval scan id: {workflow.approval_scan_id}',
        f'- Reconcile scan id: {workflow.reconcile_scan_id}',
        '',
        '## Checks',
        '',
    ]
    for name, ok, detail in recorder.checks:
        marker = 'x' if ok else ' '
        suffix = f' -- {detail}' if detail else ''
        lines.append(f'- [{marker}] {name}{suffix}')
    lines.extend([
        '',
        '## Observations retained in the report (whose observation)',
        '',
        '| Approved file | Status | Finding hash | Origin scan / stage | Carried |',
        '| --- | --- | --- | --- | --- |',
    ])
    for entry in data['files']:
        if entry['observations']:
            obs = entry['observations'][0]
            lines.append(
                f"| {entry['approved_path']} | {entry['status']} | "
                f"{obs['hashed_secret'][:12]} | {obs['scan_id']} / {obs['stage']} | "
                f"{'yes' if obs['carried'] else 'no'} |",
            )
        else:
            lines.append(
                f"| {entry['approved_path']} | {entry['status']} | - | - | - |",
            )
    lines.append('')
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def finish(recorder: CheckRecorder, out_dir: Path, work_dir: Path) -> int:
    print('')
    if recorder.failed:
        print(f'{len(recorder.failed)} check(s) FAILED. Artifacts: {out_dir}')
        return 1
    print(f'All {len(recorder.checks)} checks PASSED. Artifacts: {out_dir}')
    shutil.rmtree(work_dir, ignore_errors=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--out',
        default=str(Path(__file__).resolve().parent / 'runtime'),
        help='Directory for manifest/bundle/report artifacts and verification.md',
    )
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_root = os.environ.get('TMPDIR') or None
    work_dir = Path(tempfile.mkdtemp(prefix='evidence-scenario-', dir=tmp_root))
    repo = work_dir / 'workspace'
    repo.mkdir()

    recorder = CheckRecorder()
    print(f'work dir: {work_dir}')
    print(f'artifacts: {out_dir}')

    git_env = {
        **os.environ,
        'GIT_AUTHOR_NAME': 'Evidence Scenario',
        'GIT_AUTHOR_EMAIL': 'evidence-scenario@example.com',
        'GIT_COMMITTER_NAME': 'Evidence Scenario',
        'GIT_COMMITTER_EMAIL': 'evidence-scenario@example.com',
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_CONFIG_SYSTEM': os.devnull,
    }

    if shutil.which('git') is None:
        recorder.check('git available', False, 'git not found on PATH')
        return finish(recorder, out_dir, work_dir)

    try:
        build_approved_tree(repo)
        run_git(repo, git_env, 'init')
        run_git(repo, git_env, 'add', '-A')
        run_git(repo, git_env, 'commit', '-m', 'approved directory state')
        approved_revision = run_git(repo, git_env, 'rev-parse', 'HEAD').stdout.strip()

        build_switched_tree(repo)
        run_git(repo, git_env, 'add', '-A')
        run_git(repo, git_env, 'commit', '-m', 'switched workspace state')
        switched_revision = run_git(repo, git_env, 'rev-parse', 'HEAD').stdout.strip()
        print(f'approved revision: {approved_revision[:12]}')
        print(f'switched revision: {switched_revision[:12]}')

        # Approval list and approval scan at the approved commit.
        run_git(repo, git_env, 'checkout', approved_revision)
        with transient_settings({'plugins_used': [{'name': 'AWSKeyDetector'}]}):
            workflow = evidence.EvidenceWorkflow(
                mode=evidence.BindingMode.AUTO,
                team='myspace-scan-queue',
            )
            manifest = workflow.approve(str(repo), revision=approved_revision)
            approval_bundle = workflow.scan_approval(manifest, str(repo))

        manifest.save(str(out_dir / 'manifest.json'))
        approval_bundle.save(str(out_dir / 'approval_observations.json'))

        recorder.check(
            'approval manifest lists the three approved file objects',
            len(manifest.files) == 3,
            ', '.join(item.path for item in manifest.files),
        )
        approval_hashes = {
            obs.approved_path: obs.hashed_secret
            for obs in approval_bundle.observations
            if obs.type == 'AWS Access Key'
        }
        recorder.check(
            'approval scan observed the approved placeholder content',
            approval_hashes.get('config/settings.env') == hash_of(APPROVED_KEY)
            and approval_hashes.get('lib/shared.txt') == hash_of(COPY_KEY)
            and approval_hashes.get('old/legacy.txt') == hash_of(RENAME_KEY),
            f'scan_id={workflow.approval_scan_id}',
        )

        # Switch the workspace to the other commit while results are prepared.
        run_git(repo, git_env, 'checkout', switched_revision)

        with transient_settings({'plugins_used': [{'name': 'AWSKeyDetector'}]}):
            binding = workflow.bind(manifest, str(repo))
            binding.save(str(out_dir / 'binding.json'))

            recorder.check(
                'binding classifies replacement/copy/rename',
                binding.status_counts() == {'bound': 1, 'renamed': 1, 'replaced': 1},
                json.dumps(binding.status_counts(), ensure_ascii=False),
            )
            replaced_id = manifest.by_path('config/settings.env').file_id
            recorder.check(
                'only the normally replaced file needs a rescan (auto mode)',
                binding.needs_rescan and binding.rescan_file_ids == [replaced_id],
                str(binding.rescan_file_ids),
            )
            renamed_binding = binding.binding_for(
                manifest.by_path('old/legacy.txt').file_id,
            )
            recorder.check(
                'renamed path confirmed by identical digest and git rename',
                renamed_binding.status == evidence.BindingStatus.RENAMED
                and renamed_binding.rename_confirmed is True
                and renamed_binding.locations[0].path == 'renamed/legacy-moved.txt',
                renamed_binding.reason,
            )
            shared_binding = binding.binding_for(manifest.by_path('lib/shared.txt').file_id)
            recorder.check(
                'equal-content copy recorded as a location of the approved object',
                shared_binding.status == evidence.BindingStatus.BOUND
                and any(
                    loc.path == 'lib/shared.copy.txt'
                    and loc.relation == evidence.LOCATION_EQUAL_COPY
                    for loc in shared_binding.locations
                ),
            )
            recorder.check(
                'the unrelated new file is flagged unapproved',
                [fp.path for fp in binding.unapproved_files] == ['new/extra.txt'],
            )

            path_binding = evidence.bind_manifest(manifest, str(repo), mode='path')
            recorder.check(
                'path mode marks the renamed object missing and requires rescan',
                path_binding.status_counts().get('missing') == 1
                and manifest.by_path('old/legacy.txt').file_id
                in path_binding.rescan_file_ids,
                json.dumps(path_binding.status_counts(), ensure_ascii=False),
            )

            merged = workflow.reconcile(manifest, binding, str(repo), approval_bundle)
            merged.save(str(out_dir / 'merged_observations.json'))
            report = workflow.report(
                manifest, binding, merged, previous=approval_bundle,
            )
            report.save(str(out_dir / 'report.json'))

        data = report.to_dict()
        recorder.check(
            'report is keyed by the approved paths, not the switched paths',
            [f['approved_path'] for f in data['files']] == [
                'config/settings.env',
                'lib/shared.txt',
                'old/legacy.txt',
            ],
        )

        replaced_entry = next(
            f for f in data['files'] if f['approved_path'] == 'config/settings.env'
        )
        fresh = replaced_entry['observations']
        recorder.check(
            'replaced object keeps the new rescan observation (switched content)',
            len(fresh) == 1
            and fresh[0]['hashed_secret'] == hash_of(SWITCHED_KEY)
            and fresh[0]['stage'] == 'rescan'
            and fresh[0]['scan_id'] == workflow.reconcile_scan_id
            and fresh[0]['carried'] is False,
            f'scan_id={fresh[0]["scan_id"] if fresh else None}',
        )
        recorder.check(
            'replaced object keeps the approval observation as superseded history',
            len(replaced_entry['superseded_observations']) == 1
            and replaced_entry['superseded_observations'][0]['hashed_secret']
            == hash_of(APPROVED_KEY)
            and replaced_entry['superseded_observations'][0]['scan_id']
            == workflow.approval_scan_id,
        )

        for approved_path, expected_key in (
            ('lib/shared.txt', COPY_KEY),
            ('old/legacy.txt', RENAME_KEY),
        ):
            entry = next(f for f in data['files'] if f['approved_path'] == approved_path)
            observations = entry['observations']
            recorder.check(
                f'{approved_path} retains the approval scan observation (no rescan)',
                len(observations) == 1
                and observations[0]['hashed_secret'] == hash_of(expected_key)
                and observations[0]['carried'] is True
                and observations[0]['stage'] == 'approval'
                and observations[0]['scan_id'] == workflow.approval_scan_id,
                f'origin={observations[0]["scan_id"] if observations else None}',
            )

        artifact_text = '\n'.join(
            path.read_text(encoding='utf-8')
            for path in out_dir.glob('*.json')
        )
        recorder.check(
            'JSON artifacts contain only hashes/metadata, never placeholder plaintext',
            all(token not in artifact_text for token in PLACEHOLDERS),
        )

        write_verification(
            out_dir / 'verification.md',
            recorder, workflow, data, approved_revision, switched_revision,
        )
        return finish(recorder, out_dir, work_dir)
    except Exception as exc:  # noqa: BLE001 - report any scenario failure
        print(f'[ERROR] scenario crashed: {type(exc).__name__}: {exc}')
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
