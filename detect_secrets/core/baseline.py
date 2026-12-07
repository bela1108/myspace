import copy
import json
import time
from typing import Any
from typing import Callable
from typing import cast
from typing import Dict
from typing import List
from typing import Optional
from typing import Union

from . import upgrades
from ..__version__ import VERSION
from ..exceptions import UnableToReadBaselineError
from ..settings import configure_settings_from_baseline
from ..settings import get_settings
from ..util.importlib import import_modules_from_package
from ..util.semver import Version
from .review import ReviewPolicy
from .scan import get_files_to_scan
from .secrets_collection import SecretsCollection


def create(
    *paths: str,
    should_scan_all_files: bool = False,
    root: str = '',
    num_processors: Optional[int] = None,
) -> SecretsCollection:
    """Scans all the files recursively in path to initialize a baseline."""
    kwargs = {}
    if num_processors:
        kwargs['num_processors'] = num_processors

    secrets = SecretsCollection(root=root)
    secrets.scan_files(
        *get_files_to_scan(*paths, should_scan_all_files=should_scan_all_files, root=root),
        **kwargs,
    )

    return secrets


def load(baseline: Dict[str, Any], filename: str = '') -> SecretsCollection:
    """
    With a given baseline file, load all settings and discovered secrets from it.

    :raises: KeyError
    """
    # This is required for backwards compatibility, and supporting upgrades from older versions.
    baseline = upgrade(baseline)

    configure_settings_from_baseline(baseline, filename=filename)
    secrets = SecretsCollection.load_from_baseline(baseline)

    # Keep review metadata attached to the collection so that a re-write
    # (e.g. an audit save) does not discard the evidence we just loaded.
    secrets.review_policy = ReviewPolicy.from_baseline(baseline)
    secrets.legacy_review_evidence = legacy_review_evidence(baseline)
    return secrets


def load_from_file(filename: str) -> Dict[str, Any]:
    """
    :raises: UnableToReadBaselineError
    :raises: InvalidBaselineError
    """
    try:
        with open(filename) as f:
            return cast(Dict[str, Any], json.loads(f.read()))
    except (FileNotFoundError, IOError, json.decoder.JSONDecodeError) as e:
        raise UnableToReadBaselineError from e


def format_for_output(secrets: SecretsCollection, is_slim_mode: bool = False) -> Dict[str, Any]:
    settings_json = get_settings().json()
    collection_policy = getattr(secrets, 'review_policy', None)
    if collection_policy is not None:
        if collection_policy.enabled:
            settings_json['review_policy'] = collection_policy.json()
        else:
            settings_json.pop('review_policy', None)

    output = {
        'version': VERSION,

        # This will populate settings of filters and plugins,
        **settings_json,

        'results': secrets.json(),
    }

    evidence = getattr(secrets, 'legacy_review_evidence', None)
    if evidence:
        output['legacy_review_evidence'] = evidence

    if not is_slim_mode:
        output['generated_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    else:
        # NOTE: This has a nice little side effect of keeping it ordered by line number,
        # even though we don't output it.
        for filename, secret_list in cast(
            Dict[str, List[Dict[str, Any]]],
            output['results'],
        ).items():
            for secret_dict in secret_list:
                secret_dict.pop('line_number', None)

    return output


def save_to_file(
    secrets: Union[SecretsCollection, Dict[str, Any]],
    filename: str,
) -> None:    # pragma: no cover
    """
    :param secrets: if this is a SecretsCollection, it will output the baseline in its latest
        format. Otherwise, you should pass in a dictionary to this function, to manually
        specify the baseline format to save as.

        If you're trying to decide the difference, ask yourself whether there are any changes
        that does not directly impact the results of the scan.
    """
    # TODO: I wonder whether this should add the `detect_secrets.filters.common.is_baseline_file`
    # filter, since we know the filename already. However, one could argue that it would cause
    # this function to "do more than one thing".
    output = secrets
    if isinstance(secrets, SecretsCollection):
        output = format_for_output(secrets)

    with open(filename, 'w') as f:
        f.write(json.dumps(output, indent=2) + '\n')


def upgrade(baseline: Dict[str, Any]) -> Dict[str, Any]:
    """
    Baselines will eventually require format changes. This function is responsible for upgrading
    an older baseline to the latest version.
    """
    baseline_version = Version(baseline['version'])
    if baseline_version >= Version(VERSION):
        return baseline

    modules = import_modules_from_package(
        upgrades,
        filter=lambda x: not _is_relevant_upgrade_module(baseline_version)(x),
    )

    # Keep the pre-upgrade document intact: older baselines have labels but no
    # reviewer signatures, and that evidence must survive for manual migration.
    original = copy.deepcopy(baseline)
    new_baseline = copy.deepcopy(baseline)
    for module in modules:
        module.upgrade(new_baseline)

    new_baseline['version'] = VERSION

    if 'legacy_review_evidence' not in new_baseline:
        results = original.get('results')
        if results is None:
            results = {}
        new_baseline['legacy_review_evidence'] = {
            'source_version': original['version'],
            'results': results,
            'note': (
                'This baseline predates two-person review. Original labels are '
                'retained here for manual migration; they are not treated as '
                'independently confirmed samples.'
            ),
        }

    return new_baseline


def legacy_review_evidence(baseline: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the pre-upgrade evidence bag, if this baseline has one."""
    return cast(Optional[Dict[str, Any]], baseline.get('legacy_review_evidence'))


def _is_relevant_upgrade_module(current_version: Version) -> Callable:
    def wrapped(module_path: str) -> bool:
        # This converts `v1_0` to `1.0`
        affected_version_string = module_path.rsplit('.', 1)[-1].lstrip('v').replace('_', '.')

        # Patch version doesn't matter, because patches should not require baseline bumps.
        affected_version = Version(f'{affected_version_string}.0')

        return current_version < affected_version

    return wrapped
