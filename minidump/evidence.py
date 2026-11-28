#!/usr/bin/env python3
#
# Dual-source evidence model for device information.
#
# Device facts of a crash can originate from the dump itself
# (e.g. the SystemInfo stream) and from out-of-band submission
# annotations. Merging both into a single dict makes later writers
# silently overwrite earlier ones. This module instead keeps every
# sourced fact as an immutable Claim, lets several Interpretations
# coexist side by side, and supports undoing a previously selected
# interpretation without losing the underlying evidence.

import enum
import json

DUMP_SOURCE_ID = 'dump'

EVIDENCE_FORMAT = 'minidump-evidence/1'

# Fields extracted from MinidumpSystemInfo into dump-sourced claims.
SYSINFO_FIELDS = [
	'ProcessorArchitecture',
	'ProcessorLevel',
	'ProcessorRevision',
	'NumberOfProcessors',
	'ProductType',
	'MajorVersion',
	'MinorVersion',
	'BuildNumber',
	'PlatformId',
	'CSDVersion',
	'SuiteMask',
	'OperatingSystem',
]


def normalize_value(value):
	"""Converts parsed values into plain, JSON-serializable facts."""
	if isinstance(value, enum.Enum):
		return value.name
	if isinstance(value, bytes):
		return value.hex()
	if isinstance(value, (list, tuple)):
		return [normalize_value(item) for item in value]
	if value is None or isinstance(value, (str, int, float, bool)):
		return value
	return str(value)


class EvidencePointer:
	"""Points to the exact place a fact was taken from."""
	def __init__(self, source_id, locator):
		self.source_id = source_id
		self.locator = locator

	def to_dict(self):
		return {'source_id': self.source_id, 'locator': self.locator}

	@staticmethod
	def from_dict(data):
		return EvidencePointer(data['source_id'], data['locator'])

	def __repr__(self):
		return '<EvidencePointer %s:%s>' % (self.source_id, self.locator)


class Claim:
	"""A single sourced fact. Claims are append-only and never mutated."""
	def __init__(self, field, value, pointer):
		self.field = field
		self.value = value
		self.pointer = pointer

	def to_dict(self):
		return {
			'field': self.field,
			'value': self.value,
			'pointer': self.pointer.to_dict(),
		}

	@staticmethod
	def from_dict(data):
		return Claim(data['field'], data['value'], EvidencePointer.from_dict(data['pointer']))

	def __repr__(self):
		return '<Claim %s=%r from %s>' % (self.field, self.value, self.pointer.source_id)


class EvidenceSource:
	"""Describes one evidence document (the dump or one annotation)."""
	def __init__(self, source_id, kind, origin=None):
		self.source_id = source_id
		self.kind = kind  # 'dump' or 'annotation'
		self.origin = origin  # e.g. file path the evidence was read from

	def to_dict(self):
		return {'source_id': self.source_id, 'kind': self.kind, 'origin': self.origin}

	@staticmethod
	def from_dict(data):
		return EvidenceSource(data['source_id'], data['kind'], data.get('origin'))


class Interpretation:
	"""A named, reversible selection of one claim per field.

	Interpretations are views over the evidence: creating one never
	changes the claims it refers to, so it can be dropped at any time
	and the facts re-derived from the original evidence.
	"""
	def __init__(self, label, selections=None, reason=None):
		self.label = label
		self.reason = reason
		# selections: {field: (source_id, claim_index)}
		self.selections = dict(selections) if selections else {}

	def to_dict(self):
		return {
			'label': self.label,
			'reason': self.reason,
			'selections': {field: list(sel) for field, sel in self.selections.items()},
		}

	@staticmethod
	def from_dict(data):
		selections = {field: tuple(sel) for field, sel in data['selections'].items()}
		return Interpretation(data['label'], selections, data.get('reason'))


class DeviceInfoEvidence:
	"""Dual-source evidence container attachable to a parse result.

	Holds every device-fact claim with its provenance, plus a stack of
	interpretations. Claims are never overwritten; conflicting sources
	live side by side and interpretations pick among them reversibly.
	"""
	def __init__(self):
		self.sources = {}   # source_id -> EvidenceSource
		self.claims = {}    # field -> [Claim, ...] in arrival order
		self.history = []   # stack of Interpretation, last one is current

	# ---- evidence ingestion (append-only) ----

	def add_source(self, source):
		self.sources[source.source_id] = source

	def add_claim(self, field, value, source_id, locator):
		if source_id not in self.sources:
			raise KeyError('Unknown source %r, register it with add_source first' % source_id)
		claim = Claim(field, normalize_value(value), EvidencePointer(source_id, locator))
		self.claims.setdefault(field, []).append(claim)
		return claim

	@staticmethod
	def from_minidump(mf, source_id=DUMP_SOURCE_ID, attach=True):
		"""Builds evidence from a parsed MinidumpFile's SystemInfo stream."""
		ev = DeviceInfoEvidence()
		ev.add_source(EvidenceSource(source_id, 'dump', origin=mf.filename))
		if mf.sysinfo is not None:
			for field in SYSINFO_FIELDS:
				value = getattr(mf.sysinfo, field, None)
				if value is not None:
					ev.add_claim(field, value, source_id, 'SystemInfoStream.%s' % field)
		if attach:
			ev.attach_to(mf)
		return ev

	def add_annotation(self, mapping, source_id, origin=None, field_map=None):
		"""Adds claims from a submission-flow annotation document.

		field_map may rename annotation keys to dump field names so that
		conflicts between the two sources are detected on the same field.
		"""
		self.add_source(EvidenceSource(source_id, 'annotation', origin=origin))
		for key, value in mapping.items():
			field = field_map.get(key, key) if field_map else key
			self.add_claim(field, value, source_id, key)

	def attach_to(self, mf):
		"""Attaches this evidence container to a parse result object."""
		mf.device_info_evidence = self
		return self

	# ---- reading the evidence ----

	def claims_for(self, field):
		return list(self.claims.get(field, []))

	def values_by_source(self, field):
		"""Side-by-side view: {source_id: value} for one field."""
		return {claim.pointer.source_id: claim.value for claim in self.claims.get(field, [])}

	def conflicts(self):
		"""Fields where sources disagree: {field: {source_id: value}}."""
		result = {}
		for field in self.claims:
			values = self.values_by_source(field)
			if len(set(repr(v) for v in values.values())) > 1:
				result[field] = values
		return result

	def missing_in(self, field):
		"""Registered sources that carry no claim for the field."""
		holders = set(self.values_by_source(field))
		return [sid for sid in self.sources if sid not in holders]

	def supplement_for(self, field):
		"""Pointers to every place the missing fact can be fetched from."""
		return [claim.pointer for claim in self.claims.get(field, [])]

	def side_by_side(self):
		"""Rows of per-source values plus the current selection, for display."""
		rows = []
		current = self.current
		for field in sorted(self.claims):
			values = self.values_by_source(field)
			selected = None
			if current is not None and field in current.selections:
				selected = current.selections[field][0]
			rows.append({
				'field': field,
				'values': values,
				'conflict': len(set(repr(v) for v in values.values())) > 1,
				'selected': selected,
				'missing_in': self.missing_in(field),
			})
		return rows

	# ---- interpretations (non-destructive) ----

	@property
	def current(self):
		return self.history[-1] if self.history else None

	def _find_claim_index(self, field, source_id):
		for idx in range(len(self.claims.get(field, [])) - 1, -1, -1):
			if self.claims[field][idx].pointer.source_id == source_id:
				return idx
		supplements = ', '.join(repr(p) for p in self.supplement_for(field)) or 'nowhere'
		raise KeyError(
			'Source %r has no claim for field %r; the fact is available from: %s'
			% (source_id, field, supplements)
		)

	def adopt(self, selections, label, reason=None):
		"""Pushes a new interpretation on the history stack.

		selections: {field: source_id}. Merges onto the current
		interpretation so selections can be refined step by step and
		later undone one step at a time.
		"""
		merged = dict(self.current.selections) if self.current else {}
		for field, source_id in selections.items():
			merged[field] = (source_id, self._find_claim_index(field, source_id))
		interp = Interpretation(label, merged, reason)
		self.history.append(interp)
		return interp

	def undo(self):
		"""Drops the most recent interpretation, restoring the previous one.

		The evidence itself is untouched, so after undoing, selections
		can be re-derived from the original claims.
		"""
		if not self.history:
			return None
		return self.history.pop()

	def reset(self):
		"""Drops all interpretations, returning to the raw evidence."""
		self.history = []

	def resolve(self, field):
		"""Value of a field under the current interpretation, else None."""
		current = self.current
		if current is None or field not in current.selections:
			return None
		source_id, claim_index = current.selections[field]
		return self.claims[field][claim_index].value

	def explain(self, field):
		"""Full picture of a field: current pick, all claims, and where
		to fetch the fact from when the selected source lacks it."""
		selected = None
		current = self.current
		if current is not None and field in current.selections:
			source_id, claim_index = current.selections[field]
			claim = self.claims[field][claim_index]
			selected = {'source_id': source_id, 'value': claim.value,
						'pointer': claim.pointer.to_dict()}
		return {
			'field': field,
			'selected': selected,
			'claims': [claim.to_dict() for claim in self.claims.get(field, [])],
			'supplements': [p.to_dict() for p in self.supplement_for(field)],
			'missing_in': self.missing_in(field),
		}

	# ---- persistence ----

	def to_dict(self):
		claims = []
		for field in self.claims:
			claims.extend(claim.to_dict() for claim in self.claims[field])
		return {
			'format': EVIDENCE_FORMAT,
			'sources': [self.sources[sid].to_dict() for sid in self.sources],
			'claims': claims,
			'history': [interp.to_dict() for interp in self.history],
		}

	@staticmethod
	def from_dict(data):
		if data.get('format') != EVIDENCE_FORMAT:
			raise ValueError('Unsupported evidence format: %r' % data.get('format'))
		ev = DeviceInfoEvidence()
		for src in data['sources']:
			ev.add_source(EvidenceSource.from_dict(src))
		for claim_data in data['claims']:
			claim = Claim.from_dict(claim_data)
			ev.claims.setdefault(claim.field, []).append(claim)
		ev.history = [Interpretation.from_dict(item) for item in data['history']]
		return ev

	def save(self, path):
		with open(path, 'w') as f:
			json.dump(self.to_dict(), f, indent=2, sort_keys=True)

	@staticmethod
	def load(path):
		with open(path, 'r') as f:
			return DeviceInfoEvidence.from_dict(json.load(f))
