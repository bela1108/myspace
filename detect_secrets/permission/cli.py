"""Glue between the ``permission`` CLI action and the projection library."""
import json
from typing import Any
from typing import Dict

from ..core import baseline as baseline_module
from ..exceptions import InvalidBaselineError
from ..exceptions import InvalidFile
from ..exceptions import UnableToReadBaselineError
from .ownership import OwnershipManifest
from .projection import BaselineCapability
from .projection import PermissionProjection
from .stats import PermissionStatistics


def run_permission_action(args: Any) -> None:
    manifest = OwnershipManifest.load_from_file(args.ownership)

    if args.audit_export:
        payload = _load_json(args.filename[0])
        rows = payload.get('results', payload if isinstance(payload, list) else [])
        capability = (
            BaselineCapability.TIMED
            if any('observed_on' in row for row in rows)
            else BaselineCapability.LEGACY
        )
        projection = PermissionProjection(
            manifest=manifest,
            capability=capability,
            today=args.today,
        )
        return json.dumps(
            projection.project_audit_export(rows, args.team),
            indent=2,
            sort_keys=True,
        )

    raw_baseline = _load_json(args.filename[0])
    capability = BaselineCapability.detect(raw_baseline)

    if args.stats:
        stats = PermissionStatistics(manifest=manifest, today=args.today)
        return json.dumps(stats.calculate(raw_baseline, args.team), indent=2, sort_keys=True)

    # Round-trip through the normal loader so version upgrades still apply,
    # then project the upgraded dictionary (timestamps survive the upgrade).
    upgraded = baseline_module.upgrade(raw_baseline)
    projection = PermissionProjection(
        manifest=manifest,
        capability=capability,
        today=args.today,
    )
    return json.dumps(
        projection.project_baseline(upgraded, args.team),
        indent=2,
        sort_keys=True,
    )


def _load_json(filename: str) -> Dict[str, Any]:
    try:
        return baseline_module.load_from_file(filename)
    except (UnableToReadBaselineError, InvalidBaselineError) as e:
        raise InvalidFile(f'Not a valid JSON file: {filename}') from e
