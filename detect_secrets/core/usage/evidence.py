import argparse
import json
import os
import sys
from typing import Any
from typing import Dict
from typing import List
from typing import cast

from .. import evidence


def add_evidence_action(parent: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = parent.add_parser(
        'evidence',
        help='Bind scan evidence to an approved file manifest across workspace changes.',
        description=(
            'Manage the approved directory list (approved file objects pinned by '
            'SHA-256), bind a switched workspace back to those objects with a '
            'team-selectable strategy, decide whether a rescan is needed, and '
            'produce a report keyed by the approved file objects with per-finding '
            'scan attribution.'
        ),
    )
    subparsers = parser.add_subparsers(dest='evidence_action', required=True)

    _add_approve_parser(subparsers)
    _add_bind_parser(subparsers)
    _add_scan_parser(subparsers)
    _add_report_parser(subparsers)
    _add_run_parser(subparsers)

    return cast(argparse.ArgumentParser, parser)


def _add_mode_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--mode',
        choices=evidence.BindingMode.ALL,
        default=None,
        help=(
            'Binding strategy: path pins approved paths only; content rebinds by '
            'SHA-256 (equal-content copies); rename also uses git rename hints; '
            'auto (default) uses content identity with rename classification. '
            'Defaults to the mode recorded in the manifest, then auto.'
        ),
    )


def _add_exclude_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--exclude',
        action='append',
        default=[],
        metavar='GLOB',
        help='Glob pattern of paths to exclude from inventory/approval (repeatable).',
    )


def _add_manifest_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--manifest',
        required=True,
        metavar='FILENAME',
        help='Path to the approval manifest JSON (the approved directory list).',
    )


def _add_root_option(parser: argparse.ArgumentParser, default: str = '.') -> None:
    parser.add_argument(
        '--root',
        default=default,
        help='Workspace root whose current files are bound (default: current directory).',
    )


def _add_approve_parser(parent: argparse._SubParsersAction) -> None:
    parser = parent.add_parser(
        'approve',
        help='Create the approved directory list (manifest) from a directory.',
    )
    _add_root_option(parser)
    _add_manifest_option(parser)
    _add_mode_option(parser)
    _add_exclude_option(parser)
    parser.add_argument('--team', default='', help='Team that owns the binding policy.')
    parser.add_argument(
        '--revision',
        default=None,
        help='Commit/revision the approval was taken from.',
    )
    parser.add_argument(
        '--scan-observations',
        default=None,
        metavar='FILENAME',
        help='Also scan the approved tree and save the attributed observations bundle.',
    )
    parser.set_defaults(evidence_handler=_handle_approve)


def _add_bind_parser(parent: argparse._SubParsersAction) -> None:
    parser = parent.add_parser(
        'bind',
        help='Bind a current workspace to the manifest and report rescan decisions.',
    )
    _add_manifest_option(parser)
    _add_root_option(parser)
    _add_mode_option(parser)
    parser.add_argument(
        '--output',
        default=None,
        metavar='FILENAME',
        help='Also save the binding report JSON.',
    )
    parser.set_defaults(evidence_handler=_handle_bind)


def _add_scan_parser(parent: argparse._SubParsersAction) -> None:
    parser = parent.add_parser(
        'scan',
        help='Carry confirmed observations forward and rescan only unconfirmed objects.',
    )
    _add_manifest_option(parser)
    _add_root_option(parser)
    _add_mode_option(parser)
    parser.add_argument(
        '--previous',
        default=None,
        metavar='FILENAME',
        help='Earlier attributed observations bundle (e.g. the approval scan).',
    )
    parser.add_argument(
        '--output',
        default=None,
        metavar='FILENAME',
        help='Save the merged observations bundle.',
    )
    parser.set_defaults(evidence_handler=_handle_scan)


def _add_report_parser(parent: argparse._SubParsersAction) -> None:
    parser = parent.add_parser(
        'report',
        help='Build the approved-object-keyed evidence report.',
    )
    _add_manifest_option(parser)
    _add_root_option(parser)
    _add_mode_option(parser)
    parser.add_argument(
        '--observations',
        required=True,
        metavar='FILENAME',
        help='Merged attributed observations bundle from the evidence scan stage.',
    )
    parser.add_argument(
        '--previous',
        default=None,
        metavar='FILENAME',
        help='Earlier observations bundle, used to retain superseded findings.',
    )
    parser.add_argument('--output', default=None, metavar='FILENAME', help='Save the report JSON.')
    parser.add_argument(
        '--format',
        choices=('json', 'markdown'),
        default='json',
        help='Output format (default: json).',
    )
    parser.set_defaults(evidence_handler=_handle_report)


def _add_run_parser(parent: argparse._SubParsersAction) -> None:
    parser = parent.add_parser(
        'run',
        help='Run approve, approval scan, bind, reconcile scan and report in one go.',
    )
    parser.add_argument(
        '--approved-root',
        required=True,
        help='Directory holding the approved input (at approval time).',
    )
    parser.add_argument(
        '--current-root',
        default=None,
        help='Switched workspace root at scan/report time (default: --approved-root).',
    )
    _add_manifest_option(parser)
    _add_mode_option(parser)
    _add_exclude_option(parser)
    parser.add_argument('--team', default='', help='Team that owns the binding policy.')
    parser.add_argument(
        '--revision',
        default=None,
        help='Approved commit/revision for git rename hints.',
    )
    parser.add_argument(
        '--report',
        default=None,
        metavar='FILENAME',
        help='Save the evidence report JSON.',
    )
    parser.add_argument(
        '--observations',
        default=None,
        metavar='FILENAME',
        help='Save the merged observations bundle JSON.',
    )
    parser.add_argument(
        '--approval-observations',
        default=None,
        metavar='FILENAME',
        help='Save the approval-scan observations bundle JSON.',
    )
    parser.add_argument(
        '--format',
        choices=('json', 'markdown'),
        default='json',
        help='Stdout format for the report (default: json).',
    )
    parser.set_defaults(evidence_handler=_handle_run)


def _resolve_excludes(root: str, manifest_path: str, extra: List[str]) -> List[str]:
    excludes = list(extra)
    root_abs = os.path.abspath(root)
    manifest_abs = os.path.abspath(manifest_path)
    try:
        inside = os.path.commonpath([root_abs, manifest_abs]) == root_abs
    except ValueError:
        inside = False
    if inside:
        excludes.append(os.path.relpath(manifest_abs, root_abs).replace(os.sep, '/'))
    return excludes


def _emit_json(payload: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + '\n')


def _handle_approve(args: argparse.Namespace) -> int:
    excludes = _resolve_excludes(args.root, args.manifest, args.exclude)
    manifest = evidence.ApprovalManifest.from_directory(
        args.root,
        mode=args.mode or evidence.BindingMode.AUTO,
        team=args.team or '',
        revision=args.revision,
        exclude=excludes,
    )
    manifest.save(args.manifest)

    summary: Dict[str, Any] = {
        'ok': True,
        'action': 'approve',
        'manifest': args.manifest,
        'manifest_id': manifest.manifest_id,
        'binding_mode': manifest.mode,
        'file_count': len(manifest.files),
    }
    if args.scan_observations:
        bundle = evidence.scan_manifest_observations(manifest, args.root)
        bundle.save(args.scan_observations)
        summary['observations'] = args.scan_observations
        summary['observation_count'] = len(bundle.observations)
    _emit_json(summary)
    return 0


def _handle_bind(args: argparse.Namespace) -> int:
    manifest = evidence.ApprovalManifest.load(args.manifest)
    binding = evidence.bind_manifest(manifest, args.root, mode=args.mode)
    data = binding.to_dict()
    if args.output:
        binding.save(args.output)
        data['saved_to'] = args.output
    _emit_json(data)
    return 0


def _handle_scan(args: argparse.Namespace) -> int:
    manifest = evidence.ApprovalManifest.load(args.manifest)
    previous = evidence.ObservationBundle.load(args.previous) if args.previous else None
    binding = evidence.bind_manifest(manifest, args.root, mode=args.mode)
    bundle = evidence.reconcile_observations(
        manifest, binding, args.root, previous,
    )
    if args.output:
        bundle.save(args.output)
    sys.stdout.write(bundle.to_json())
    return 0


def _handle_report(args: argparse.Namespace) -> int:
    manifest = evidence.ApprovalManifest.load(args.manifest)
    observations = evidence.ObservationBundle.load(args.observations)
    previous = evidence.ObservationBundle.load(args.previous) if args.previous else None
    binding = evidence.bind_manifest(manifest, args.root, mode=args.mode)
    report = evidence.build_evidence_report(
        manifest, binding, observations, previous=previous,
    )
    if args.output:
        report.save(args.output)
    if args.format == 'markdown':
        sys.stdout.write(evidence.render_markdown(report))
    else:
        sys.stdout.write(report.to_json())
    return 0


def _handle_run(args: argparse.Namespace) -> int:
    current_root = args.current_root or args.approved_root
    workflow = evidence.EvidenceWorkflow(
        mode=args.mode or evidence.BindingMode.AUTO,
        team=args.team or '',
    )
    result = workflow.run(
        args.approved_root,
        current_root,
        manifest_path=args.manifest,
        approval_observations_path=args.approval_observations,
        observations_path=args.observations,
        report_path=args.report,
        revision=args.revision,
        exclude=args.exclude,
    )
    if args.format == 'markdown':
        sys.stdout.write(evidence.render_markdown(result.report))
    else:
        sys.stdout.write(result.report.to_json())
    return 0


def handle_evidence_action(args: argparse.Namespace) -> int:
    handler = getattr(args, 'evidence_handler', None)
    if handler is None:
        print('error: the evidence action requires a subcommand', file=sys.stderr)
        return 2
    return cast(int, handler(args))
