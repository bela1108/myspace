import io
import json
import os
import shutil
import subprocess
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from detect_secrets.core import evidence
from detect_secrets.core.potential_secret import PotentialSecret
from detect_secrets.main import main as detect_secrets_main
from detect_secrets.settings import transient_settings


# Harmless, obviously-fake placeholder strings (AWS docs-style key IDs).
# They are not real credentials and only produce deterministic findings.
PLACEHOLDER_REPLACED_APPROVED = 'AKIAIOSFODNN7EXAMPLE'
PLACEHOLDER_REPLACED_SWITCHED = 'AKIATESTPLACEHOLDER0'
PLACEHOLDER_COPY = 'AKIAEXAMPLECOPY00000'
PLACEHOLDER_RENAME = 'AKIARENAMEME00000000'
PLACEHOLDER_NEW = 'AKIANEWCOMMITPLACEH0'

ALL_PLACEHOLDERS = (
    PLACEHOLDER_REPLACED_APPROVED,
    PLACEHOLDER_REPLACED_SWITCHED,
    PLACEHOLDER_COPY,
    PLACEHOLDER_RENAME,
    PLACEHOLDER_NEW,
)


def secret_hash(value: str) -> str:
    return PotentialSecret.hash_secret(value)


def write_file(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding='utf-8')
    return path


def build_approved_tree(root: Path) -> None:
    write_file(
        root / 'config' / 'settings.env',
        f'aws_access_key_id = {PLACEHOLDER_REPLACED_APPROVED}\n',
    )
    write_file(root / 'lib' / 'shared.txt', f'token = {PLACEHOLDER_COPY}\n')
    write_file(root / 'old' / 'legacy.txt', f'token = {PLACEHOLDER_RENAME}\n')


def build_current_tree(root: Path) -> None:
    # Switched workspace: normal replacement at the approved path,
    # an equal-content copy beside the original, and a renamed path.
    write_file(
        root / 'config' / 'settings.env',
        f'aws_access_key_id = {PLACEHOLDER_REPLACED_SWITCHED}\n',
    )
    write_file(root / 'lib' / 'shared.txt', f'token = {PLACEHOLDER_COPY}\n')
    write_file(
        root / 'lib' / 'shared.copy.txt',
        f'token = {PLACEHOLDER_COPY}\n',
    )
    write_file(
        root / 'renamed' / 'legacy-moved.txt',
        f'token = {PLACEHOLDER_RENAME}\n',
    )
    write_file(root / 'new' / 'extra.txt', f'token = {PLACEHOLDER_NEW}\n')


def switch_workspace_in_place(root: Path) -> None:
    write_file(
        root / 'config' / 'settings.env',
        f'aws_access_key_id = {PLACEHOLDER_REPLACED_SWITCHED}\n',
    )
    write_file(
        root / 'lib' / 'shared.copy.txt',
        f'token = {PLACEHOLDER_COPY}\n',
    )
    (root / 'renamed').mkdir(parents=True, exist_ok=True)
    shutil.move(
        str(root / 'old' / 'legacy.txt'),
        str(root / 'renamed' / 'legacy-moved.txt'),
    )
    write_file(root / 'new' / 'extra.txt', f'token = {PLACEHOLDER_NEW}\n')


def report_entry(report_data: dict, approved_path: str) -> dict:
    matches = [
        entry for entry in report_data['files']
        if entry['approved_path'] == approved_path
    ]
    assert len(matches) == 1
    return matches[0]


@pytest.fixture
def aws_only_settings():
    with transient_settings({
        'plugins_used': [{'name': 'AWSKeyDetector'}],
    }):
        yield


class TestApprovalManifest:
    @staticmethod
    def test_from_directory_pins_approved_file_objects(tmp_path: Path) -> None:
        approved_root = tmp_path / 'approved'
        build_approved_tree(approved_root)

        manifest = evidence.ApprovalManifest.from_directory(
            str(approved_root),
            mode=evidence.BindingMode.AUTO,
            team='scan-queue',
        )

        assert manifest.mode == 'auto'
        assert manifest.team == 'scan-queue'
        assert [item.path for item in manifest.files] == [
            'config/settings.env',
            'lib/shared.txt',
            'old/legacy.txt',
        ]
        for approved in manifest.files:
            actual_digest, actual_size = evidence.sha256_file(
                str(approved_root / approved.path),
            )
            assert approved.sha256 == actual_digest
            assert approved.size == actual_size
            assert approved.file_id.startswith('AF-')
        assert len(manifest.content_digest()) == 64

    @staticmethod
    def test_manifest_json_round_trip(tmp_path: Path) -> None:
        approved_root = tmp_path / 'approved'
        build_approved_tree(approved_root)
        manifest = evidence.ApprovalManifest.from_directory(
            str(approved_root),
            mode=evidence.BindingMode.PATH,
            revision='abc123',
        )
        manifest_path = tmp_path / 'manifest.json'
        manifest.save(str(manifest_path))

        loaded = evidence.ApprovalManifest.load(str(manifest_path))
        assert loaded.mode == 'path'
        assert loaded.revision == 'abc123'
        assert [item.path for item in loaded.files] == [
            'config/settings.env',
            'lib/shared.txt',
            'old/legacy.txt',
        ]
        assert loaded.content_digest() == manifest.content_digest()

    @staticmethod
    def test_invalid_mode_is_rejected() -> None:
        with pytest.raises(ValueError):
            evidence.BindingMode.normalize('magic')


class TestBindingClassification:
    @staticmethod
    def test_auto_mode_handles_replacement_copy_and_rename(tmp_path: Path) -> None:
        approved_root = tmp_path / 'approved'
        current_root = tmp_path / 'current'
        build_approved_tree(approved_root)
        build_current_tree(current_root)
        manifest = evidence.ApprovalManifest.from_directory(str(approved_root))

        binding = evidence.bind_manifest(manifest, str(current_root))

        assert binding.mode == 'auto'
        assert binding.status_counts() == {
            'bound': 1,
            'renamed': 1,
            'replaced': 1,
        }
        replaced_id = manifest.by_path('config/settings.env').file_id
        assert binding.needs_rescan is True
        assert binding.rescan_file_ids == [replaced_id]

        replaced = binding.binding_for(replaced_id)
        assert replaced.status == evidence.BindingStatus.REPLACED
        assert replaced.rescan_required is True
        assert replaced.locations[0].relation == evidence.LOCATION_SAME_PATH_DRIFTED
        assert replaced.locations[0].sha256 != manifest.by_path(
            'config/settings.env',
        ).sha256

        shared = binding.binding_for(manifest.by_path('lib/shared.txt').file_id)
        assert shared.status == evidence.BindingStatus.BOUND
        assert shared.rescan_required is False
        assert {location.path: location.relation for location in shared.locations} == {
            'lib/shared.txt': evidence.LOCATION_APPROVED_PATH,
            'lib/shared.copy.txt': evidence.LOCATION_EQUAL_COPY,
        }

        renamed = binding.binding_for(manifest.by_path('old/legacy.txt').file_id)
        assert renamed.status == evidence.BindingStatus.RENAMED
        assert renamed.rescan_required is False
        assert renamed.locations[0].path == 'renamed/legacy-moved.txt'
        assert renamed.locations[0].relation == evidence.LOCATION_RENAME_TARGET

        assert [item.path for item in binding.unapproved_files] == ['new/extra.txt']

    @staticmethod
    def test_path_mode_does_not_rebind_rename_or_copy(tmp_path: Path) -> None:
        approved_root = tmp_path / 'approved'
        current_root = tmp_path / 'current'
        build_approved_tree(approved_root)
        build_current_tree(current_root)
        manifest = evidence.ApprovalManifest.from_directory(str(approved_root))

        binding = evidence.bind_manifest(manifest, str(current_root), mode='path')

        assert binding.status_counts() == {
            'bound': 1,
            'missing': 1,
            'replaced': 1,
        }
        assert set(binding.rescan_file_ids) == {
            manifest.by_path('config/settings.env').file_id,
            manifest.by_path('old/legacy.txt').file_id,
        }
        renamed = binding.binding_for(manifest.by_path('old/legacy.txt').file_id)
        assert renamed.status == evidence.BindingStatus.MISSING
        assert renamed.rescan_required is True
        # The equal-content location is still reported for manual confirmation.
        assert renamed.locations[0].path == 'renamed/legacy-moved.txt'

    @staticmethod
    def test_content_mode_confirms_rename_by_digest(tmp_path: Path) -> None:
        approved_root = tmp_path / 'approved'
        current_root = tmp_path / 'current'
        build_approved_tree(approved_root)
        build_current_tree(current_root)
        manifest = evidence.ApprovalManifest.from_directory(str(approved_root))

        binding = evidence.bind_manifest(manifest, str(current_root), mode='content')
        renamed = binding.binding_for(manifest.by_path('old/legacy.txt').file_id)
        assert renamed.status == evidence.BindingStatus.RENAMED
        assert renamed.rename_confirmed is False  # no git history in this fixture
        assert renamed.rescan_required is False

    @staticmethod
    def test_empty_workspace_marks_everything_missing(tmp_path: Path) -> None:
        approved_root = tmp_path / 'approved'
        build_approved_tree(approved_root)
        manifest = evidence.ApprovalManifest.from_directory(str(approved_root))

        binding = evidence.bind_manifest(manifest, str(tmp_path / 'empty'))

        assert binding.needs_rescan is True
        assert len(binding.rescan_file_ids) == 3
        assert all(
            item.status == evidence.BindingStatus.MISSING
            for item in binding.bindings
        )


class TestWorkflowAttribution:
    @staticmethod
    def test_switching_inputs_between_stages_keeps_right_observations(
        tmp_path: Path,
        aws_only_settings,
    ) -> None:
        workspace = tmp_path / 'workspace'
        build_approved_tree(workspace)

        workflow = evidence.EvidenceWorkflow(mode='auto', team='scan-queue')
        manifest = workflow.approve(str(workspace))
        approval_bundle = workflow.scan_approval(manifest, str(workspace))

        approval_hashes = {
            observation.approved_path: observation.hashed_secret
            for observation in approval_bundle.observations
            if observation.type == 'AWS Access Key'
        }
        assert approval_hashes['config/settings.env'] == secret_hash(
            PLACEHOLDER_REPLACED_APPROVED,
        )
        assert approval_hashes['lib/shared.txt'] == secret_hash(PLACEHOLDER_COPY)
        assert approval_hashes['old/legacy.txt'] == secret_hash(PLACEHOLDER_RENAME)

        # The workspace switches to the other commit/state while results prepare.
        switch_workspace_in_place(workspace)

        binding = workflow.bind(manifest, str(workspace))
        assert binding.rescan_file_ids == [
            manifest.by_path('config/settings.env').file_id,
        ]

        merged = workflow.reconcile(manifest, binding, str(workspace), approval_bundle)
        report = workflow.report(
            manifest, binding, merged, previous=approval_bundle,
        )
        data = report.to_dict()

        assert [entry['approved_path'] for entry in data['files']] == [
            'config/settings.env',
            'lib/shared.txt',
            'old/legacy.txt',
        ]
        summary = data['summary']
        assert summary['active_observations'] == 3
        assert summary['carried_observations'] == 2
        assert summary['fresh_observations'] == 1
        assert summary['superseded_observations'] == 1
        assert summary['unapproved_files'] == 1

        replaced_entry = report_entry(data, 'config/settings.env')
        assert replaced_entry['status'] == 'replaced'
        assert len(replaced_entry['observations']) == 1
        fresh_observation = replaced_entry['observations'][0]
        assert fresh_observation['hashed_secret'] == secret_hash(
            PLACEHOLDER_REPLACED_SWITCHED,
        )
        assert fresh_observation['stage'] == 'rescan'
        assert fresh_observation['carried'] is False
        assert fresh_observation['scan_id'] == workflow.reconcile_scan_id
        assert len(replaced_entry['superseded_observations']) == 1
        superseded = replaced_entry['superseded_observations'][0]
        assert superseded['hashed_secret'] == secret_hash(
            PLACEHOLDER_REPLACED_APPROVED,
        )
        assert superseded['scan_id'] == workflow.approval_scan_id
        assert superseded['lifecycle'] == 'superseded'

        shared_entry = report_entry(data, 'lib/shared.txt')
        assert shared_entry['status'] == 'bound'
        assert len(shared_entry['observations']) == 1
        carried_shared = shared_entry['observations'][0]
        assert carried_shared['hashed_secret'] == secret_hash(PLACEHOLDER_COPY)
        assert carried_shared['carried'] is True
        assert carried_shared['stage'] == 'approval'
        assert carried_shared['scan_id'] == workflow.approval_scan_id

        renamed_entry = report_entry(data, 'old/legacy.txt')
        assert renamed_entry['status'] == 'renamed'
        carried_renamed = renamed_entry['observations'][0]
        assert carried_renamed['hashed_secret'] == secret_hash(PLACEHOLDER_RENAME)
        assert carried_renamed['carried'] is True
        assert carried_renamed['scan_id'] == workflow.approval_scan_id

        # The report is keyed by approved objects; new paths only appear as locations.
        report_blob = json.dumps(data)
        assert 'lib/shared.copy.txt' in report_blob
        assert 'renamed/legacy-moved.txt' in report_blob
        for placeholder in ALL_PLACEHOLDERS:
            assert placeholder not in report_blob

        markdown = evidence.render_markdown(report)
        assert 'config/settings.env' in markdown
        assert workflow.approval_scan_id in markdown

    @staticmethod
    def test_functional_workflow_persists_bundles_and_report(
        tmp_path: Path,
        aws_only_settings,
    ) -> None:
        approved_root = tmp_path / 'approved'
        current_root = tmp_path / 'current'
        build_approved_tree(approved_root)
        build_current_tree(current_root)
        artifacts = tmp_path / 'artifacts'

        result = evidence.run_evidence_workflow(
            str(approved_root),
            str(current_root),
            mode='auto',
            team='queue',
            manifest_path=str(artifacts / 'manifest.json'),
            report_path=str(artifacts / 'report.json'),
            observations_path=str(artifacts / 'merged.json'),
        )

        assert (artifacts / 'manifest.json').is_file()
        assert (artifacts / 'report.json').is_file()
        assert (artifacts / 'merged.json').is_file()

        loaded_manifest = evidence.ApprovalManifest.load(str(artifacts / 'manifest.json'))
        loaded_bundle = evidence.ObservationBundle.load(str(artifacts / 'merged.json'))
        report_data = json.loads((artifacts / 'report.json').read_text(encoding='utf-8'))

        assert len(loaded_manifest.files) == 3
        assert len(loaded_bundle.observations) == 3
        assert report_data['format'] == evidence.REPORT_FORMAT
        assert report_entry(report_data, 'config/settings.env')['status'] == 'replaced'
        assert result.report.to_dict() == report_data


class TestGitCommitSwitch:
    @staticmethod
    def test_git_commit_switch_confirms_rename(
        tmp_path: Path,
        aws_only_settings,
    ) -> None:
        git_executable = shutil.which('git')
        if git_executable is None:
            pytest.skip('git is required for the commit-switch scenario')

        repo = tmp_path / 'repo'
        repo.mkdir()
        git_env = {
            **os.environ,
            'GIT_AUTHOR_NAME': 'Scenario CI',
            'GIT_AUTHOR_EMAIL': 'ci@example.com',
            'GIT_COMMITTER_NAME': 'Scenario CI',
            'GIT_COMMITTER_EMAIL': 'ci@example.com',
            'GIT_CONFIG_GLOBAL': os.devnull,
            'GIT_CONFIG_SYSTEM': os.devnull,
        }

        def git(*arguments: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [git_executable, '-C', str(repo), *arguments],
                env=git_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
            )

        build_approved_tree(repo)
        git('init')
        git('add', '-A')
        git('commit', '-m', 'approved commit')
        approved_revision = git('rev-parse', 'HEAD').stdout.strip()

        switch_workspace_in_place(repo)
        git('add', '-A')
        git('commit', '-m', 'switched commit')
        switched_revision = git('rev-parse', 'HEAD').stdout.strip()

        # Approval and the approval scan run at the approved commit; then the
        # workspace is switched to the other commit while results are prepared.
        git('checkout', approved_revision)
        workflow = evidence.EvidenceWorkflow(mode='auto', team='git-queue')
        manifest = workflow.approve(str(repo), revision=approved_revision)
        approval_bundle = workflow.scan_approval(manifest, str(repo))

        git('checkout', switched_revision)
        binding = workflow.bind(manifest, str(repo))

        assert binding.revision == switched_revision
        renamed = binding.binding_for(manifest.by_path('old/legacy.txt').file_id)
        assert renamed.status == evidence.BindingStatus.RENAMED
        assert renamed.rename_confirmed is True
        assert renamed.locations[0].path == 'renamed/legacy-moved.txt'

        content_binding = evidence.bind_manifest(
            manifest, str(repo), mode='content',
        )
        content_renamed = content_binding.binding_for(
            manifest.by_path('old/legacy.txt').file_id,
        )
        assert content_renamed.status == evidence.BindingStatus.RENAMED
        assert content_renamed.rename_confirmed is False

        merged = workflow.reconcile(manifest, binding, str(repo), approval_bundle)
        report = workflow.report(
            manifest, binding, merged, previous=approval_bundle,
        )
        renamed_entry = report_entry(report.to_dict(), 'old/legacy.txt')
        assert renamed_entry['observations'][0]['carried'] is True
        assert renamed_entry['observations'][0]['scan_id'] == workflow.approval_scan_id


class TestEvidenceCLI:
    @staticmethod
    def test_approve_bind_and_run_cli(tmp_path: Path) -> None:
        approved_root = tmp_path / 'approved'
        current_root = tmp_path / 'current'
        write_file(
            approved_root / 'config' / 'settings.env',
            f'key = {PLACEHOLDER_REPLACED_APPROVED}\n',
        )
        write_file(
            current_root / 'config' / 'settings.env',
            f'key = {PLACEHOLDER_REPLACED_SWITCHED}\n',
        )
        artifacts = tmp_path / 'artifacts'
        manifest_path = artifacts / 'manifest.json'

        with transient_settings({'plugins_used': [{'name': 'AWSKeyDetector'}]}):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = detect_secrets_main([
                    'evidence', 'approve',
                    '--root', str(approved_root),
                    '--manifest', str(manifest_path),
                    '--mode', 'auto',
                    '--team', 'cli-team',
                ])
            assert exit_code == 0
            approve_summary = json.loads(stdout.getvalue())
            assert approve_summary['file_count'] == 1
            assert approve_summary['binding_mode'] == 'auto'

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = detect_secrets_main([
                    'evidence', 'bind',
                    '--manifest', str(manifest_path),
                    '--root', str(approved_root),
                ])
            assert exit_code == 0
            binding_payload = json.loads(stdout.getvalue())
            assert binding_payload['summary']['status_counts'] == {'bound': 1}

            report_path = artifacts / 'report.json'
            observations_path = artifacts / 'merged.json'
            approval_path = artifacts / 'approval.json'
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = detect_secrets_main([
                    'evidence', 'run',
                    '--approved-root', str(approved_root),
                    '--current-root', str(current_root),
                    '--manifest', str(artifacts / 'run-manifest.json'),
                    '--approval-observations', str(approval_path),
                    '--observations', str(observations_path),
                    '--report', str(report_path),
                    '--mode', 'auto',
                ])
            assert exit_code == 0
            report_payload = json.loads(stdout.getvalue())
            assert report_payload['format'] == evidence.REPORT_FORMAT

        report_data = json.loads(report_path.read_text(encoding='utf-8'))
        entry = report_entry(report_data, 'config/settings.env')
        assert entry['status'] == 'replaced'
        assert entry['observations'][0]['hashed_secret'] == secret_hash(
            PLACEHOLDER_REPLACED_SWITCHED,
        )
        assert entry['superseded_observations'][0]['hashed_secret'] == secret_hash(
            PLACEHOLDER_REPLACED_APPROVED,
        )
        assert approval_path.is_file()
        assert observations_path.is_file()

    @staticmethod
    def test_report_markdown_cli(tmp_path: Path) -> None:
        root = tmp_path / 'workspace'
        write_file(root / 'a.txt', f'token = {PLACEHOLDER_COPY}\n')
        manifest_path = tmp_path / 'manifest.json'
        observations_path = tmp_path / 'observations.json'

        with transient_settings({'plugins_used': [{'name': 'AWSKeyDetector'}]}):
            assert detect_secrets_main([
                'evidence', 'approve',
                '--root', str(root),
                '--manifest', str(manifest_path),
                '--scan-observations', str(observations_path),
            ]) == 0
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = detect_secrets_main([
                    'evidence', 'report',
                    '--manifest', str(manifest_path),
                    '--root', str(root),
                    '--observations', str(observations_path),
                    '--format', 'markdown',
                ])
            assert exit_code == 0

        markdown = stdout.getvalue()
        assert 'evidence binding report' in markdown
        assert 'a.txt' in markdown

    @staticmethod
    def test_evidence_requires_subcommand() -> None:
        with pytest.raises(SystemExit):
            detect_secrets_main(['evidence'])
