"""
Team-selectable file-evidence binding for the scan-queue approval workflow.

The scan queue first obtains an approved directory list: a set of approved
file objects, each pinned by its path and content digest.  While scan results
are being prepared, the working tree may switch to another commit.  This means
that, by report time:

* an approved path may hold different bytes (a normal file replacement);
* the approved bytes may be confirmable at another path (an equal-content copy);
* or the approved path may have been renamed to a new location.

This module binds the current workspace files back to the approved objects with
a team-selected strategy (path, content, rename or auto) and decides, for every
approved object, whether the observations already collected remain valid or a
rescan is required.  Reports are always keyed by the approved file objects, and
every observation preserves the identity of the scan that produced it.

The module only deals with secret hashes and metadata; plaintext secret values
never leave the scanning step and are never written into manifests or reports.
"""

import fnmatch
import hashlib
import json
import os
import posixpath
import subprocess
import time
import uuid
from collections import defaultdict
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Sequence
from typing import Tuple

from .potential_secret import PotentialSecret
from .scan import scan_file


MANIFEST_FORMAT = 'detect-secrets-approval-manifest'
MANIFEST_VERSION = 1
OBSERVATIONS_FORMAT = 'detect-secrets-evidence-observations'
OBSERVATIONS_VERSION = 1
REPORT_FORMAT = 'detect-secrets-evidence-report'
REPORT_VERSION = 1

DEFAULT_EXCLUDE_PATTERNS: Tuple[str, ...] = (
    '.git/*',
    '.hg/*',
    '.svn/*',
    '__pycache__/*',
    '*.pyc',
)


class BindingMode:
    """Team-selectable strategy used to bind current files to approved objects."""

    PATH = 'path'
    CONTENT = 'content'
    RENAME = 'rename'
    AUTO = 'auto'

    ALL: Tuple[str, ...] = (PATH, CONTENT, RENAME, AUTO)

    @classmethod
    def normalize(cls, value: Optional[str]) -> str:
        if not value:
            return cls.AUTO
        normalized = str(value).strip().lower()
        if normalized not in cls.ALL:
            raise ValueError(
                f'Unsupported evidence binding mode: {value!r}. '
                f'Expected one of: {", ".join(cls.ALL)}',
            )
        return normalized


class BindingStatus:
    """Primary resolution outcome for one approved file object."""

    BOUND = 'bound'          # approved path present with identical bytes
    COPIED = 'copied'        # approved content confirmed at a copy/extra location
    RENAMED = 'renamed'      # approved path gone, identical bytes at one new path
    REPLACED = 'replaced'    # approved path present, but bytes changed
    MISSING = 'missing'       # approved bytes cannot be confirmed anywhere


# Relation of a current workspace location to an approved file object.
LOCATION_APPROVED_PATH = 'approved-path'
LOCATION_SAME_PATH_DRIFTED = 'same-path-drifted'
LOCATION_EQUAL_COPY = 'equal-content-copy'
LOCATION_RENAME_TARGET = 'rename-target'


def now_utc_iso() -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def new_scan_id(prefix: str) -> str:
    return f'{prefix}-{uuid.uuid4().hex[:12]}'


def sha256_file(path: str) -> Tuple[str, int]:
    """Return the SHA-256 digest and byte size of a file."""
    digest = hashlib.sha256()
    size = 0
    with open(path, 'rb') as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def to_posix_relative(path: str, root: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, '/')


def is_excluded(relative_posix: str, patterns: Sequence[str]) -> bool:
    """Match a POSIX-style relative path against glob/exclude patterns."""
    basename = posixpath.basename(relative_posix)
    for raw_pattern in patterns:
        pattern = raw_pattern.replace(os.sep, '/')
        if fnmatch.fnmatch(relative_posix, pattern) or fnmatch.fnmatch(basename, pattern):
            return True

        # Bare directory names and trailing-slash patterns exclude whole trees.
        if pattern.endswith('/') or pattern.endswith('/*') or '*' not in pattern:
            prefix = pattern.rstrip('/').rstrip('*').rstrip('/')
            if prefix and (
                relative_posix == prefix
                or relative_posix.startswith(prefix + '/')
            ):
                return True
    return False


def detect_git_revision(root: str) -> Optional[str]:
    """Return the current HEAD commit of root if it is a git repository."""
    try:
        result = subprocess.run(
            ['git', '-C', root, 'rev-parse', 'HEAD'],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    revision = result.stdout.strip()
    return revision or None


def detect_git_renames(
    root: str,
    old_revision: Optional[str],
    new_revision: Optional[str],
) -> Dict[str, str]:
    """Return {old_path: new_path} renames reported by git between revisions."""
    if not old_revision or not new_revision or old_revision == new_revision:
        return {}
    try:
        result = subprocess.run(
            [
                'git', '-C', root, 'diff', '--name-status',
                '--find-renames', old_revision, new_revision,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if result.returncode != 0:
        return {}

    renames: Dict[str, str] = {}
    for line in result.stdout.splitlines():
        fields = line.split('\t')
        if not fields or not fields[0].startswith('R'):
            continue
        if len(fields) >= 3:
            old_path = fields[1].replace(os.sep, '/')
            new_path = fields[2].replace(os.sep, '/')
            renames[old_path] = new_path
    return renames


class FileFingerprint:
    """A current workspace file identified by its path and content digest."""

    def __init__(self, path: str, sha256: str, size: int) -> None:
        self.path = path.replace(os.sep, '/')
        self.sha256 = sha256.lower()
        self.size = size

    def to_dict(self) -> Dict[str, Any]:
        return {'path': self.path, 'sha256': self.sha256, 'size': self.size}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'FileFingerprint':
        return cls(str(data['path']), str(data['sha256']), int(data.get('size', 0)))


def inventory_directory(
    root: str,
    exclude: Optional[Sequence[str]] = None,
) -> Dict[str, FileFingerprint]:
    """Hash every regular file under root and key it by POSIX relative path."""
    root_abs = os.path.abspath(root)
    patterns: Tuple[str, ...] = (
        *DEFAULT_EXCLUDE_PATTERNS,
        *(tuple(exclude) if exclude else ()),
    )
    inventory: Dict[str, FileFingerprint] = {}

    for directory_path, directory_names, filenames in os.walk(root_abs, followlinks=False):
        kept_directories: List[str] = []
        for directory_name in directory_names:
            relative_directory = to_posix_relative(
                os.path.join(directory_path, directory_name), root_abs,
            )
            if not is_excluded(relative_directory, patterns) and not is_excluded(
                relative_directory + '/', patterns,
            ):
                kept_directories.append(directory_name)
        directory_names[:] = sorted(kept_directories)

        for filename in sorted(filenames):
            full_path = os.path.join(directory_path, filename)
            if os.path.islink(full_path) or not os.path.isfile(full_path):
                continue
            relative_path = to_posix_relative(full_path, root_abs)
            if is_excluded(relative_path, patterns):
                continue
            try:
                digest, size = sha256_file(full_path)
            except OSError:
                continue
            inventory[relative_path] = FileFingerprint(relative_path, digest, size)

    return inventory


class ApprovedFile:
    """One approved file object: the authoritative identity for report output."""

    def __init__(
        self,
        file_id: str,
        path: str,
        sha256: str,
        size: int = 0,
        revision: Optional[str] = None,
        metadata: Optional[Dict[str, str]] = None,
    ) -> None:
        if not file_id:
            raise ValueError('An approved file requires a file_id')
        if not path:
            raise ValueError('An approved file requires a path')
        if not sha256:
            raise ValueError('An approved file requires a sha256 digest')
        self.file_id = file_id
        self.path = path.replace(os.sep, '/')
        self.sha256 = sha256.lower()
        self.size = int(size or 0)
        self.revision = revision
        self.metadata: Dict[str, str] = dict(metadata or {})

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            'file_id': self.file_id,
            'path': self.path,
            'sha256': self.sha256,
            'size': self.size,
        }
        if self.revision:
            result['revision'] = self.revision
        if self.metadata:
            result['metadata'] = dict(self.metadata)
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'ApprovedFile':
        return cls(
            file_id=str(data['file_id']),
            path=str(data['path']),
            sha256=str(data['sha256']),
            size=int(data.get('size', 0)),
            revision=data.get('revision'),
            metadata=dict(data['metadata']) if data.get('metadata') else None,
        )


class ApprovalManifest:
    """The approved directory list (a team-pinned set of approved file objects)."""

    def __init__(
        self,
        files: Sequence[ApprovedFile],
        *,
        mode: str = BindingMode.AUTO,
        team: str = '',
        root: str = '',
        revision: Optional[str] = None,
        created_at: Optional[str] = None,
        manifest_id: Optional[str] = None,
        format: str = MANIFEST_FORMAT,
        version: int = MANIFEST_VERSION,
    ) -> None:
        self.files: List[ApprovedFile] = list(files)
        self.mode = BindingMode.normalize(mode)
        self.team = team
        self.root = root
        self.revision = revision
        self.created_at = created_at or now_utc_iso()
        self.manifest_id = manifest_id or f'AM-{uuid.uuid4().hex[:12]}'
        self.format = format
        self.version = version

    @classmethod
    def from_directory(
        cls,
        directory: str,
        *,
        mode: str = BindingMode.AUTO,
        team: str = '',
        revision: Optional[str] = None,
        exclude: Optional[Sequence[str]] = None,
        file_id_prefix: str = 'AF',
        root_label: Optional[str] = None,
    ) -> 'ApprovalManifest':
        """Approve every regular file in directory as a file object."""
        inventory = inventory_directory(directory, exclude=exclude)
        files: List[ApprovedFile] = []
        for index, fingerprint in enumerate(inventory.values(), start=1):
            files.append(
                ApprovedFile(
                    file_id=f'{file_id_prefix}-{index:04d}',
                    path=fingerprint.path,
                    sha256=fingerprint.sha256,
                    size=fingerprint.size,
                    revision=revision,
                ),
            )
        return cls(
            files,
            mode=mode,
            team=team,
            root=root_label or os.path.abspath(directory),
            revision=revision,
        )

    def get(self, file_id: str) -> Optional[ApprovedFile]:
        for approved in self.files:
            if approved.file_id == file_id:
                return approved
        return None

    def by_path(self, path: str) -> Optional[ApprovedFile]:
        normalized = path.replace(os.sep, '/')
        for approved in self.files:
            if approved.path == normalized:
                return approved
        return None

    def by_sha256(self, digest: str) -> List[ApprovedFile]:
        normalized = digest.lower()
        return [approved for approved in self.files if approved.sha256 == normalized]

    def content_digest(self) -> str:
        """Stable digest over the approved file objects (integrity fingerprint)."""
        payload = json.dumps(
            [
                {
                    'file_id': approved.file_id,
                    'path': approved.path,
                    'sha256': approved.sha256,
                    'size': approved.size,
                }
                for approved in self.files
            ],
            sort_keys=True,
            separators=(',', ':'),
        )
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            'format': self.format,
            'version': self.version,
            'manifest_id': self.manifest_id,
            'created_at': self.created_at,
            'team': self.team,
            'binding_mode': self.mode,
            'root': self.root,
            'revision': self.revision,
            'file_count': len(self.files),
            'manifest_sha256': self.content_digest(),
            'files': [approved.to_dict() for approved in self.files],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + '\n'

    def save(self, filename: str) -> None:
        directory = os.path.dirname(os.path.abspath(filename))
        os.makedirs(directory, exist_ok=True)
        with open(filename, 'w', encoding='utf-8') as handle:
            handle.write(self.to_json())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'ApprovalManifest':
        format_ = data.get('format', MANIFEST_FORMAT)
        if format_ != MANIFEST_FORMAT:
            raise ValueError(f'Unsupported approval manifest format: {format_!r}')
        files = [ApprovedFile.from_dict(item) for item in data.get('files', [])]
        return cls(
            files,
            mode=str(data.get('binding_mode', BindingMode.AUTO)),
            team=str(data.get('team', '')),
            root=str(data.get('root', '')),
            revision=data.get('revision'),
            created_at=data.get('created_at'),
            manifest_id=data.get('manifest_id'),
            version=int(data.get('version', MANIFEST_VERSION)),
        )

    @classmethod
    def load(cls, filename: str) -> 'ApprovalManifest':
        with open(filename, encoding='utf-8') as handle:
            data = json.load(handle)
        return cls.from_dict(data)


class BindingLocation:
    """A current workspace file associated with an approved object."""

    def __init__(self, path: str, sha256: str, size: int, relation: str) -> None:
        self.path = path.replace(os.sep, '/')
        self.sha256 = sha256.lower()
        self.size = size
        self.relation = relation

    def to_dict(self) -> Dict[str, Any]:
        return {
            'path': self.path,
            'sha256': self.sha256,
            'size': self.size,
            'relation': self.relation,
        }


class FileBinding:
    """Binding resolution and rescan decision for one approved file object."""

    def __init__(self, approved: ApprovedFile) -> None:
        self.file_id = approved.file_id
        self.approved_path = approved.path
        self.approved_sha256 = approved.sha256
        self.status: str = BindingStatus.MISSING
        self.rescan_required: bool = True
        self.confirmed: bool = False
        self.rename_confirmed: bool = False
        self.reason: str = ''
        self.locations: List[BindingLocation] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            'file_id': self.file_id,
            'approved_path': self.approved_path,
            'approved_sha256': self.approved_sha256,
            'status': self.status,
            'rescan_required': self.rescan_required,
            'content_confirmed': self.confirmed,
            'rename_confirmed': self.rename_confirmed,
            'reason': self.reason,
            'locations': [location.to_dict() for location in self.locations],
        }


class BindingReport:
    """Result of binding every approved object against the current workspace."""

    def __init__(
        self,
        manifest: ApprovalManifest,
        mode: str,
        root: str,
        inventory: Dict[str, FileFingerprint],
        bindings: List[FileBinding],
        revision: Optional[str] = None,
    ) -> None:
        self.manifest = manifest
        self.mode = BindingMode.normalize(mode)
        self.root = root
        self.revision = revision
        self.inventory = inventory
        self.bindings = bindings
        self.unapproved_files = self._compute_unapproved()

    def _compute_unapproved(self) -> List[FileFingerprint]:
        claimed_paths = {
            location.path
            for binding in self.bindings
            for location in binding.locations
        }
        approved_paths = {approved.path for approved in self.manifest.files}
        approved_hashes = {approved.sha256 for approved in self.manifest.files}
        unapproved: List[FileFingerprint] = []
        for relative_path, fingerprint in sorted(self.inventory.items()):
            if relative_path in claimed_paths:
                continue
            if relative_path in approved_paths or fingerprint.sha256 in approved_hashes:
                continue
            unapproved.append(fingerprint)
        return unapproved

    @property
    def needs_rescan(self) -> bool:
        return any(binding.rescan_required for binding in self.bindings)

    @property
    def rescan_file_ids(self) -> List[str]:
        return [
            binding.file_id
            for binding in self.bindings
            if binding.rescan_required
        ]

    def status_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = defaultdict(int)
        for binding in self.bindings:
            counts[binding.status] += 1
        return dict(sorted(counts.items()))

    def binding_for(self, file_id: str) -> Optional[FileBinding]:
        for binding in self.bindings:
            if binding.file_id == file_id:
                return binding
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            'format': 'detect-secrets-evidence-binding/1',
            'generated_at': now_utc_iso(),
            'binding_mode': self.mode,
            'workspace_root': self.root,
            'workspace_revision': self.revision,
            'manifest_id': self.manifest.manifest_id,
            'manifest_revision': self.manifest.revision,
            'summary': {
                'approved_files': len(self.bindings),
                'status_counts': self.status_counts(),
                'needs_rescan': self.needs_rescan,
                'rescan_file_ids': self.rescan_file_ids,
                'inventory_files': len(self.inventory),
                'unapproved_files': len(self.unapproved_files),
            },
            'needs_rescan': self.needs_rescan,
            'rescan_file_ids': self.rescan_file_ids,
            'bindings': [binding.to_dict() for binding in self.bindings],
            'unapproved_files': [
                fingerprint.to_dict() for fingerprint in self.unapproved_files
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + '\n'

    def save(self, filename: str) -> None:
        directory = os.path.dirname(os.path.abspath(filename))
        os.makedirs(directory, exist_ok=True)
        with open(filename, 'w', encoding='utf-8') as handle:
            handle.write(self.to_json())


def _add_location(
    binding: FileBinding,
    fingerprint: FileFingerprint,
    relation: str,
) -> None:
    binding.locations.append(
        BindingLocation(
            fingerprint.path,
            fingerprint.sha256,
            fingerprint.size,
            relation,
        ),
    )


def _bind_path_mode(
    binding: FileBinding,
    approved: ApprovedFile,
    same_path: Optional[FileFingerprint],
    same_hash: List[FileFingerprint],
) -> None:
    if same_path is not None and same_path.sha256 == approved.sha256:
        binding.status = BindingStatus.BOUND
        binding.confirmed = True
        binding.rescan_required = False
        binding.reason = 'approved path is present with identical content (path-pinned)'
        _add_location(binding, same_path, LOCATION_APPROVED_PATH)
        for fingerprint in same_hash:
            if fingerprint.path != approved.path:
                _add_location(binding, fingerprint, LOCATION_EQUAL_COPY)
        return

    if same_path is not None:
        binding.status = BindingStatus.REPLACED
        binding.rescan_required = True
        binding.reason = (
            'approved path holds different content; the path-pinned team policy '
            'requires a rescan of the replacement'
        )
        _add_location(binding, same_path, LOCATION_SAME_PATH_DRIFTED)
        for fingerprint in same_hash:
            _add_location(binding, fingerprint, LOCATION_EQUAL_COPY)
        return

    binding.status = BindingStatus.MISSING
    binding.rescan_required = True
    binding.reason = (
        'approved path is absent; path-pinned binding does not rebind '
        'equal-content copies or renames'
    )
    for fingerprint in same_hash:
        _add_location(binding, fingerprint, LOCATION_EQUAL_COPY)


def _bind_content_mode(
    binding: FileBinding,
    approved: ApprovedFile,
    same_path: Optional[FileFingerprint],
    same_hash: List[FileFingerprint],
    mode: str,
    git_renames: Dict[str, str],
) -> None:
    same_hash_elsewhere = [
        fingerprint for fingerprint in same_hash
        if fingerprint.path != approved.path
    ]

    if same_path is not None and same_path.sha256 == approved.sha256:
        binding.status = BindingStatus.BOUND
        binding.confirmed = True
        binding.rescan_required = False
        binding.reason = 'approved object confirmed at its approved path by SHA-256'
        _add_location(binding, same_path, LOCATION_APPROVED_PATH)
        for fingerprint in same_hash_elsewhere:
            _add_location(binding, fingerprint, LOCATION_EQUAL_COPY)
        return

    if same_path is not None:
        # The approved path is occupied by different bytes.
        _add_location(binding, same_path, LOCATION_SAME_PATH_DRIFTED)
        if same_hash_elsewhere:
            binding.status = BindingStatus.COPIED
            binding.confirmed = True
            binding.rescan_required = False
            binding.reason = (
                'approved path was replaced, but the approved content is '
                'confirmed at an equal-content location'
            )
            for fingerprint in same_hash_elsewhere:
                _add_location(binding, fingerprint, LOCATION_EQUAL_COPY)
            return

        binding.status = BindingStatus.REPLACED
        binding.rescan_required = True
        binding.reason = (
            'approved path content changed and the approved digest is not '
            'present elsewhere; a rescan is required'
        )
        return

    # The approved path is gone.
    targets = same_hash_elsewhere or same_hash
    if targets:
        git_target = git_renames.get(approved.path)
        if len(targets) == 1:
            target = targets[0]
            relation = LOCATION_RENAME_TARGET
            binding.status = BindingStatus.RENAMED
            binding.reason = (
                'approved path is gone and identical content was found at one '
                'new path; the approved observations remain valid'
            )
            if git_target == target.path and mode in (BindingMode.RENAME, BindingMode.AUTO):
                binding.rename_confirmed = True
                binding.reason += ' (git rename detected)'
            _add_location(binding, target, relation)
        else:
            binding.status = BindingStatus.COPIED
            binding.reason = (
                'approved path is gone and identical content was found at '
                f'{len(targets)} paths; the approved observations remain valid'
            )
            binding.confirmed = True
            binding.rescan_required = False
            for fingerprint in targets:
                _add_location(binding, fingerprint, LOCATION_EQUAL_COPY)
        if binding.status == BindingStatus.RENAMED:
            binding.confirmed = True
            binding.rescan_required = False
        return

    binding.status = BindingStatus.MISSING
    binding.rescan_required = True
    binding.reason = 'approved content digest was not found in the current workspace'


def bind_manifest(
    manifest: ApprovalManifest,
    root: str = '.',
    *,
    mode: Optional[str] = None,
    inventory: Optional[Dict[str, FileFingerprint]] = None,
    revision: Optional[str] = None,
) -> BindingReport:
    """Resolve every approved object against the current workspace input."""
    selected_mode = BindingMode.normalize(mode or manifest.mode)
    root_abs = os.path.abspath(root) if root else os.getcwd()
    if inventory is None:
        inventory = inventory_directory(root_abs)
    if revision is None:
        revision = detect_git_revision(root_abs)
    git_renames = detect_git_renames(root_abs, manifest.revision, revision)

    by_path = {
        relative_path: fingerprint
        for relative_path, fingerprint in inventory.items()
    }
    by_hash: Dict[str, List[FileFingerprint]] = defaultdict(list)
    for fingerprint in inventory.values():
        by_hash[fingerprint.sha256].append(fingerprint)
    for fingerprints in by_hash.values():
        fingerprints.sort(key=lambda item: item.path)

    bindings: List[FileBinding] = []
    for approved in manifest.files:
        binding = FileBinding(approved)
        same_path = by_path.get(approved.path)
        same_hash = by_hash.get(approved.sha256, [])
        if selected_mode == BindingMode.PATH:
            _bind_path_mode(binding, approved, same_path, same_hash)
        else:
            _bind_content_mode(
                binding,
                approved,
                same_path,
                same_hash,
                selected_mode,
                git_renames,
            )
        bindings.append(binding)

    return BindingReport(
        manifest,
        selected_mode,
        root_abs,
        inventory,
        bindings,
        revision=revision,
    )


class EvidenceObservation:
    """A detect-secrets finding attributed to an approved file object."""

    def __init__(
        self,
        *,
        observation_id: str,
        file_id: str,
        approved_path: str,
        type: str,
        hashed_secret: str,
        line_number: int = 0,
        scan_id: str = '',
        stage: str = 'scan',
        source_path: str = '',
        source_sha256: str = '',
        carried: bool = False,
        is_secret: Optional[bool] = None,
        is_verified: bool = False,
    ) -> None:
        self.observation_id = observation_id
        self.file_id = file_id
        self.approved_path = approved_path
        self.type = type
        self.hashed_secret = hashed_secret
        self.line_number = line_number
        self.scan_id = scan_id
        self.stage = stage
        self.source_path = source_path
        self.source_sha256 = source_sha256
        self.carried = carried
        self.is_secret = is_secret
        self.is_verified = is_verified

    @staticmethod
    def make_id(
        file_id: str,
        secret_type: str,
        hashed_secret: str,
        line_number: int,
    ) -> str:
        raw = '|'.join([file_id, secret_type, hashed_secret, str(line_number)])
        return 'OBS-' + hashlib.sha1(raw.encode('utf-8')).hexdigest()[:16]

    @classmethod
    def from_potential_secret(
        cls,
        secret: PotentialSecret,
        *,
        file_id: str,
        approved_path: str,
        scan_id: str,
        stage: str,
        source_path: str,
        source_sha256: str,
        carried: bool = False,
    ) -> 'EvidenceObservation':
        line_number = secret.line_number or 0
        return cls(
            observation_id=cls.make_id(
                file_id,
                secret.type,
                secret.secret_hash,
                line_number,
            ),
            file_id=file_id,
            approved_path=approved_path,
            type=secret.type,
            hashed_secret=secret.secret_hash,
            line_number=line_number,
            scan_id=scan_id,
            stage=stage,
            source_path=source_path,
            source_sha256=source_sha256,
            carried=carried,
            is_secret=secret.is_secret,
            is_verified=secret.is_verified,
        )

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            'observation_id': self.observation_id,
            'file_id': self.file_id,
            'approved_path': self.approved_path,
            'type': self.type,
            'hashed_secret': self.hashed_secret,
            'line_number': self.line_number,
            'scan_id': self.scan_id,
            'stage': self.stage,
            'source_path': self.source_path,
            'source_sha256': self.source_sha256,
            'carried': self.carried,
            'is_verified': self.is_verified,
        }
        if self.is_secret is not None:
            result['is_secret'] = self.is_secret
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'EvidenceObservation':
        return cls(
            observation_id=str(data['observation_id']),
            file_id=str(data['file_id']),
            approved_path=str(data['approved_path']),
            type=str(data['type']),
            hashed_secret=str(data['hashed_secret']),
            line_number=int(data.get('line_number', 0)),
            scan_id=str(data.get('scan_id', '')),
            stage=str(data.get('stage', 'scan')),
            source_path=str(data.get('source_path', '')),
            source_sha256=str(data.get('source_sha256', '')),
            carried=bool(data.get('carried', False)),
            is_secret=data.get('is_secret'),
            is_verified=bool(data.get('is_verified', False)),
        )


class ObservationBundle:
    """A named scan run's attributed observations."""

    def __init__(
        self,
        observations: Sequence[EvidenceObservation],
        *,
        scan_id: str,
        stage: str = 'scan',
        created_at: Optional[str] = None,
        format: str = OBSERVATIONS_FORMAT,
        version: int = OBSERVATIONS_VERSION,
    ) -> None:
        self.observations: List[EvidenceObservation] = list(observations)
        self.scan_id = scan_id
        self.stage = stage
        self.created_at = created_at or now_utc_iso()
        self.format = format
        self.version = version

    def by_file(self) -> Dict[str, List[EvidenceObservation]]:
        grouped: Dict[str, List[EvidenceObservation]] = defaultdict(list)
        for observation in self.observations:
            grouped[observation.file_id].append(observation)
        return dict(grouped)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'format': self.format,
            'version': self.version,
            'scan_id': self.scan_id,
            'stage': self.stage,
            'created_at': self.created_at,
            'count': len(self.observations),
            'observations': [observation.to_dict() for observation in self.observations],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False) + '\n'

    def save(self, filename: str) -> None:
        directory = os.path.dirname(os.path.abspath(filename))
        os.makedirs(directory, exist_ok=True)
        with open(filename, 'w', encoding='utf-8') as handle:
            handle.write(self.to_json())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'ObservationBundle':
        if data.get('format', OBSERVATIONS_FORMAT) != OBSERVATIONS_FORMAT:
            raise ValueError('Unsupported evidence observations format')
        return cls(
            [EvidenceObservation.from_dict(item) for item in data.get('observations', [])],
            scan_id=str(data.get('scan_id', '')),
            stage=str(data.get('stage', 'scan')),
            created_at=data.get('created_at'),
            version=int(data.get('version', OBSERVATIONS_VERSION)),
        )

    @classmethod
    def load(cls, filename: str) -> 'ObservationBundle':
        with open(filename, encoding='utf-8') as handle:
            data = json.load(handle)
        return cls.from_dict(data)


def scan_path_observations(
    path: str,
    *,
    file_id: str,
    approved_path: str,
    scan_id: str,
    stage: str,
    source_path: Optional[str] = None,
    carried: bool = False,
) -> List[EvidenceObservation]:
    """Run detect-secrets on one file and project findings with attribution."""
    absolute_path = path if os.path.isabs(path) else os.path.abspath(path)
    if not os.path.isfile(absolute_path):
        return []
    source_digest, _ = sha256_file(absolute_path)
    provenance_path = source_path or to_posix_relative(
        absolute_path, os.getcwd(),
    )

    observations: List[EvidenceObservation] = []
    for secret in scan_file(absolute_path):
        observations.append(
            EvidenceObservation.from_potential_secret(
                secret,
                file_id=file_id,
                approved_path=approved_path,
                scan_id=scan_id,
                stage=stage,
                source_path=provenance_path,
                source_sha256=source_digest,
                carried=carried,
            ),
        )
    return observations


def scan_manifest_observations(
    manifest: ApprovalManifest,
    root: str,
    *,
    scan_id: Optional[str] = None,
    stage: str = 'approval',
) -> ObservationBundle:
    """Scan every approved object at its approved path under root."""
    effective_scan_id = scan_id or new_scan_id('approval')
    root_abs = os.path.abspath(root)
    observations: List[EvidenceObservation] = []
    for approved in manifest.files:
        target = os.path.join(root_abs, *approved.path.split('/'))
        observations.extend(
            scan_path_observations(
                target,
                file_id=approved.file_id,
                approved_path=approved.path,
                scan_id=effective_scan_id,
                stage=stage,
                source_path=approved.path,
            ),
        )
    return ObservationBundle(observations, scan_id=effective_scan_id, stage=stage)


def reconcile_observations(
    manifest: ApprovalManifest,
    binding: BindingReport,
    current_root: str,
    previous: Optional[ObservationBundle],
    *,
    scan_id: Optional[str] = None,
    stage: str = 'rescan',
) -> ObservationBundle:
    """Carry confirmed observations forward; rescan only unconfirmed objects.

    Objects whose approved bytes are still confirmable (bound / equal-copy /
    rename) reuse the earlier observations with their original scan attribution.
    Objects that require a rescan are re-read at the approved path in the
    current workspace, so the new observations describe the replacement bytes.
    """
    effective_scan_id = scan_id or new_scan_id('reconcile')
    previous_by_file = previous.by_file() if previous is not None else {}
    root_abs = os.path.abspath(current_root)
    observations: List[EvidenceObservation] = []

    for file_binding in binding.bindings:
        if not file_binding.rescan_required:
            for old_observation in previous_by_file.get(file_binding.file_id, []):
                carried = EvidenceObservation.from_dict(old_observation.to_dict())
                carried.carried = True
                observations.append(carried)
            continue

        target = os.path.join(root_abs, *file_binding.approved_path.split('/'))
        if os.path.isfile(target):
            observations.extend(
                scan_path_observations(
                    target,
                    file_id=file_binding.file_id,
                    approved_path=file_binding.approved_path,
                    scan_id=effective_scan_id,
                    stage=stage,
                    source_path=file_binding.approved_path,
                    carried=False,
                ),
            )

    return ObservationBundle(observations, scan_id=effective_scan_id, stage='reconcile')


class EvidenceReport:
    """Final report keyed by approved file objects with observation attribution."""

    def __init__(self, data: Dict[str, Any]) -> None:
        self.data = data

    def to_dict(self) -> Dict[str, Any]:
        return self.data

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.data, indent=indent, ensure_ascii=False) + '\n'

    def save(self, filename: str) -> None:
        directory = os.path.dirname(os.path.abspath(filename))
        os.makedirs(directory, exist_ok=True)
        with open(filename, 'w', encoding='utf-8') as handle:
            handle.write(self.to_json())


def build_evidence_report(
    manifest: ApprovalManifest,
    binding: BindingReport,
    observations: ObservationBundle,
    *,
    previous: Optional[ObservationBundle] = None,
    generated_at: Optional[str] = None,
    note: str = '',
) -> EvidenceReport:
    """Assemble the approved-object-keyed report with provenance per finding."""
    active_by_file = observations.by_file()
    previous_by_file = previous.by_file() if previous is not None else {}

    report_files: List[Dict[str, Any]] = []
    total_active = 0
    total_carried = 0
    total_fresh = 0
    total_superseded = 0

    for file_binding in binding.bindings:
        active = sorted(
            active_by_file.get(file_binding.file_id, []),
            key=lambda item: (item.line_number, item.type, item.hashed_secret),
        )
        superseded: List[Dict[str, Any]] = []
        if file_binding.rescan_required:
            for old_observation in previous_by_file.get(file_binding.file_id, []):
                item = old_observation.to_dict()
                item['lifecycle'] = 'superseded'
                item['superseded_reason'] = file_binding.status
                superseded.append(item)

        carried_count = sum(1 for item in active if item.carried)
        fresh_count = len(active) - carried_count
        total_active += len(active)
        total_carried += carried_count
        total_fresh += fresh_count
        total_superseded += len(superseded)

        report_files.append({
            'file_id': file_binding.file_id,
            'approved_path': file_binding.approved_path,
            'approved_sha256': file_binding.approved_sha256,
            'status': file_binding.status,
            'rescan_required': file_binding.rescan_required,
            'content_confirmed': file_binding.confirmed,
            'rename_confirmed': file_binding.rename_confirmed,
            'reason': file_binding.reason,
            'locations': [location.to_dict() for location in file_binding.locations],
            'observations': [item.to_dict() for item in active],
            'observation_count': len(active),
            'carried_observation_count': carried_count,
            'fresh_observation_count': fresh_count,
            'superseded_observations': superseded,
        })

    report = {
        'format': REPORT_FORMAT,
        'version': REPORT_VERSION,
        'generated_at': generated_at or now_utc_iso(),
        'team': manifest.team,
        'binding_mode': binding.mode,
        'note': note,
        'manifest': {
            'manifest_id': manifest.manifest_id,
            'team': manifest.team,
            'approved_root': manifest.root,
            'approved_revision': manifest.revision,
            'manifest_sha256': manifest.content_digest(),
            'file_count': len(manifest.files),
        },
        'workspace': {
            'root': binding.root,
            'revision': binding.revision,
            'inventory_file_count': len(binding.inventory),
        },
        'summary': {
            'approved_files': len(report_files),
            'status_counts': binding.status_counts(),
            'needs_rescan': binding.needs_rescan,
            'rescan_file_ids': binding.rescan_file_ids,
            'active_observations': total_active,
            'carried_observations': total_carried,
            'fresh_observations': total_fresh,
            'superseded_observations': total_superseded,
            'unapproved_files': len(binding.unapproved_files),
        },
        'needs_rescan': binding.needs_rescan,
        'rescan_file_ids': binding.rescan_file_ids,
        'files': report_files,
        'unapproved_files': [
            fingerprint.to_dict() for fingerprint in binding.unapproved_files
        ],
    }
    return EvidenceReport(report)


def render_markdown(report: EvidenceReport) -> str:
    """Render a compact human-readable summary of an evidence report."""
    backtick = chr(96)
    data = report.to_dict()
    rescan_list = ', '.join(data['rescan_file_ids']) or 'none'
    lines = [
        '# Detect-secrets evidence binding report',
        '',
        f'- Mode: {backtick}{data["binding_mode"]}{backtick}',
        f'- Approved files: {data["summary"]["approved_files"]}',
        f'- Rescan needed: {data["needs_rescan"]} ({rescan_list})',
        f'- Observations: {data["summary"]["active_observations"]} active '
        f'({data["summary"]["carried_observations"]} carried, '
        f'{data["summary"]["fresh_observations"]} freshly scanned)',
        '',
        '| Approved file | Status | Rescan | Observations (origin scan / stage) |',
        '| --- | --- | --- | --- |',
    ]
    for file_entry in data['files']:
        origins = []
        for observation in file_entry['observations']:
            marker = 'carried' if observation['carried'] else 'fresh'
            origins.append(
                f"{observation['type']}@L{observation['line_number']} "
                f"[{observation['scan_id']}/{observation['stage']}/{marker}]",
            )
        approved = f'{backtick}{file_entry["approved_path"]}{backtick}'
        rescan = 'yes' if file_entry['rescan_required'] else 'no'
        origin_text = '; '.join(origins) or '-'
        lines.append(
            f'| {approved} | {file_entry["status"]} | {rescan} | {origin_text} |',
        )
    if data['unapproved_files']:
        lines.extend(['', '## Unapproved current files', ''])
        for fingerprint in data['unapproved_files']:
            short_hash = fingerprint['sha256'][:12]
            lines.append(
                f"- {backtick}{fingerprint['path']}{backtick} "
                f'({backtick}{short_hash}{backtick})',
            )
    return '\n'.join(lines) + '\n'


class WorkflowResult:
    def __init__(
        self,
        manifest: ApprovalManifest,
        approval_observations: ObservationBundle,
        binding: BindingReport,
        merged_observations: ObservationBundle,
        report: EvidenceReport,
    ) -> None:
        self.manifest = manifest
        self.approval_observations = approval_observations
        self.binding = binding
        self.merged_observations = merged_observations
        self.report = report


class EvidenceWorkflow:
    """Drive the approve -> scan -> bind -> reconcile -> report stages.

    Each stage takes its own explicit input root, so callers can switch the
    workspace (for example by checking out another commit) between stages.
    """

    def __init__(self, *, mode: str = BindingMode.AUTO, team: str = '') -> None:
        self.mode = BindingMode.normalize(mode)
        self.team = team
        self.approval_scan_id = new_scan_id('approval')
        self.reconcile_scan_id = new_scan_id('reconcile')

    def approve(
        self,
        approved_root: str,
        *,
        manifest_path: Optional[str] = None,
        revision: Optional[str] = None,
        exclude: Optional[Sequence[str]] = None,
    ) -> ApprovalManifest:
        manifest = ApprovalManifest.from_directory(
            approved_root,
            mode=self.mode,
            team=self.team,
            revision=revision,
            exclude=exclude,
        )
        if manifest_path:
            manifest.save(manifest_path)
        return manifest

    def scan_approval(
        self,
        manifest: ApprovalManifest,
        approved_root: str,
    ) -> ObservationBundle:
        return scan_manifest_observations(
            manifest,
            approved_root,
            scan_id=self.approval_scan_id,
            stage='approval',
        )

    def bind(
        self,
        manifest: ApprovalManifest,
        current_root: str,
        *,
        mode: Optional[str] = None,
    ) -> BindingReport:
        return bind_manifest(manifest, current_root, mode=mode or self.mode)

    def reconcile(
        self,
        manifest: ApprovalManifest,
        binding: BindingReport,
        current_root: str,
        previous: Optional[ObservationBundle],
    ) -> ObservationBundle:
        return reconcile_observations(
            manifest,
            binding,
            current_root,
            previous,
            scan_id=self.reconcile_scan_id,
        )

    def report(
        self,
        manifest: ApprovalManifest,
        binding: BindingReport,
        observations: ObservationBundle,
        *,
        previous: Optional[ObservationBundle] = None,
        note: str = '',
    ) -> EvidenceReport:
        return build_evidence_report(
            manifest,
            binding,
            observations,
            previous=previous,
            note=note,
        )

    def run(
        self,
        approved_root: str,
        current_root: str,
        *,
        manifest_path: Optional[str] = None,
        approval_observations_path: Optional[str] = None,
        observations_path: Optional[str] = None,
        report_path: Optional[str] = None,
        revision: Optional[str] = None,
        exclude: Optional[Sequence[str]] = None,
        note: str = '',
    ) -> WorkflowResult:
        manifest = self.approve(
            approved_root,
            manifest_path=manifest_path,
            revision=revision,
            exclude=exclude,
        )
        approval = self.scan_approval(manifest, approved_root)
        if approval_observations_path:
            approval.save(approval_observations_path)
        binding = self.bind(manifest, current_root)
        merged = self.reconcile(manifest, binding, current_root, approval)
        if observations_path:
            merged.save(observations_path)
        report = self.report(manifest, binding, merged, previous=approval, note=note)
        if report_path:
            report.save(report_path)
        return WorkflowResult(manifest, approval, binding, merged, report)


def run_evidence_workflow(
    approved_root: str,
    current_root: str,
    *,
    mode: str = BindingMode.AUTO,
    team: str = '',
    manifest_path: Optional[str] = None,
    report_path: Optional[str] = None,
    observations_path: Optional[str] = None,
    revision: Optional[str] = None,
    exclude: Optional[Sequence[str]] = None,
    note: str = '',
) -> WorkflowResult:
    """Convenience functional entry point for the full three-stage workflow."""
    workflow = EvidenceWorkflow(mode=mode, team=team)
    return workflow.run(
        approved_root,
        current_root,
        manifest_path=manifest_path,
        report_path=report_path,
        observations_path=observations_path,
        revision=revision,
        exclude=exclude,
        note=note,
    )
