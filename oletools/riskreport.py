#!/usr/bin/env python
"""
riskreport.py

Versioned, reproducible risk reports for oletools/oleid observations.

An OleID run answers two different questions:

* what did the offline file-format parser observe, and
* what risk did the scanner decide from those observations?

The first question is mostly stable for an unchanged file.  The second one
changes whenever the scanner or its classification policy changes.  This
module records both, together with the policy snapshot that produced the
decision, so an archived report can be kept as evidence and a later run can
be compared with it without losing attribution.

Reports are plain JSON with a versioned schema.  Observations use stable IDs,
carry the rule that classified them, and the decision lists only the
observations that actually contributed to it.  Loading an older report applies
a semantic migration to the current schema, while the original archived file
is never modified.

The module is deliberately offline: it only uses the data already read from
the file and the selected policy.  No network lookup or dynamic feed is
required to reproduce a decision.
"""

from __future__ import print_function

import argparse
import hashlib
import json
import os
import sys
import time


__version__ = '1.0.0'

SCHEMA = 'oletools.riskreport'
SCHEMA_VERSION = '1.0.0'

DEFAULT_POLICY_NAME = 'oleid-offline'
DEFAULT_POLICY_VERSION = '1.0.0'

# The order is intentional: error is the most urgent outcome, while info and
# unknown are evidence but not decision inputs.
RISK_RANK = {
    'none': 0,
    'info': 0,
    'unknown': 0,
    'low': 1,
    'medium': 2,
    'high': 3,
    'error': 4,
}

DECISION_LEVELS = ('none', 'low', 'medium', 'high', 'error')


def normalize_risk(value):
    """Return the canonical lower-case spelling of an OleID risk value."""
    if value is None:
        return 'unknown'
    if isinstance(value, bytes):
        value = value.decode('utf-8', 'replace')
    text = str(value).strip().lower()
    aliases = {
        'med': 'medium',
        'moderate': 'medium',
        '': 'unknown',
    }
    return aliases.get(text, text)


def risk_rank(value):
    """Numeric rank used to order observations and derive a decision."""
    return RISK_RANK.get(normalize_risk(value), 0)


def canonical_json(value):
    """Stable JSON used for fingerprints and equality checks."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True)


def json_safe(value):
    """Convert OleID values (including bytes) to deterministic JSON values."""
    if isinstance(value, bytes):
        try:
            return value.decode('utf-8')
        except UnicodeDecodeError:
            return value.decode('latin-1')
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    if isinstance(value, dict):
        return dict((str(key), json_safe(item)) for key, item in value.items())
    return str(value)


def make_subject(filename, data):
    """Build the stable subject identity used by a report."""
    name = os.path.basename(filename) if filename else '<memory>'
    return {
        'name': name,
        'sha256': hashlib.sha256(data).hexdigest(),
        'size': len(data),
    }


# ---------------------------------------------------------------------------
# Classification policy
# ---------------------------------------------------------------------------

class Rule(object):
    """One classification rule: observation ID + observed risk -> severity."""

    def __init__(self, rule_id, indicator='*', when_risk='*',
                 severity='observed', decisive=None, description=''):
        self.id = rule_id
        self.indicator = indicator
        self.when_risk = when_risk
        self.severity = severity
        # None means "derive from severity": any non-zero rank is decisive.
        self.decisive = decisive
        self.description = description

    def matches(self, indicator_id, observed_risk):
        indicator_ok = self.indicator == '*' or self.indicator == indicator_id
        risk_ok = (self.when_risk == '*' or
                   normalize_risk(self.when_risk) ==
                   normalize_risk(observed_risk))
        return indicator_ok and risk_ok

    def resolve_severity(self, observed_risk):
        if self.severity == 'observed':
            return normalize_risk(observed_risk)
        return normalize_risk(self.severity)

    def resolve_decisive(self, severity):
        if self.decisive is None:
            return risk_rank(severity) > 0
        return bool(self.decisive)

    def to_dict(self):
        return {
            'id': self.id,
            'indicator': self.indicator,
            'when_risk': normalize_risk(self.when_risk)
            if self.when_risk != '*' else '*',
            'severity': self.severity,
            'decisive': self.decisive,
            'description': self.description,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            data.get('id'),
            data.get('indicator', '*'),
            data.get('when_risk', data.get('risk', '*')),
            data.get('severity', 'observed'),
            data.get('decisive'),
            data.get('description', ''),
        )


class Policy(object):
    """An ordered rule set plus a name/version snapshot."""

    def __init__(self, name, version, rules, description=''):
        self.name = name
        self.version = version
        self.rules = list(rules)
        self.description = description
        self.fingerprint = hashlib.sha256(
            canonical_json([rule.to_dict() for rule in self.rules])
            .encode('utf-8')).hexdigest()

    def evaluate(self, indicator_id, observed_risk):
        for rule in self.rules:
            if rule.matches(indicator_id, observed_risk):
                severity = rule.resolve_severity(observed_risk)
                return rule, severity, rule.resolve_decisive(severity)
        # A policy loaded from disk may be incomplete.  Keep the observation
        # reproducible by falling back to the observed risk rather than hiding
        # it.
        fallback = Rule('policy.unmatched', '*', '*', 'observed')
        severity = fallback.resolve_severity(observed_risk)
        return fallback, severity, fallback.resolve_decisive(severity)

    def to_dict(self):
        return {
            'name': self.name,
            'version': self.version,
            'fingerprint': self.fingerprint,
            'description': self.description,
            'rules': [rule.to_dict() for rule in self.rules],
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            data.get('name', DEFAULT_POLICY_NAME),
            data.get('version', 'unknown'),
            [Rule.from_dict(rule) for rule in data.get('rules', [])],
            data.get('description', ''),
        )

    @classmethod
    def load(cls, path):
        with open(path, 'r') as handle:
            data = json.load(handle)
        if 'policy' in data and isinstance(data['policy'], dict):
            data = data['policy']
        return cls.from_dict(data)


def default_rules():
    """The built-in offline classification policy."""
    return [
        Rule('oleid.vba.suspicious_macros', 'vba', 'HIGH', 'high',
             True, 'VBA macros containing suspicious keywords'),
        Rule('oleid.vba.macros_present', 'vba', 'Medium', 'medium',
             True, 'VBA macros present without a suspicious keyword'),
        Rule('oleid.vba.error', 'vba', 'Error', 'error', True,
             'VBA analysis raised an error'),
        Rule('oleid.xlm.macros_present', 'xlm', 'Medium', 'medium',
             True, 'Excel 4/XLM macros present'),
        Rule('oleid.xlm.error', 'xlm', 'Error', 'error', True,
             'XLM analysis raised an error'),
        Rule('oleid.encryption.present', 'encrypted', 'low', 'low', True,
             'The file is encrypted'),
        Rule('oleid.encryption.error', 'encrypted', 'Error', 'error', True,
             'Encryption check raised an error'),
        Rule('oleid.external_relationships.present', 'ext_rels', 'HIGH',
             'high', True, 'External relationship found'),
        Rule('oleid.object_pool.present', 'ObjectPool', 'low', 'low', True,
             'ObjectPool stream found'),
        Rule('oleid.flash.present', 'flash', 'Medium', 'medium', True,
             'Embedded Flash object found'),
        Rule('oleid.format.file_type', 'ftype', '*', 'info', False,
             'Observed file format'),
        Rule('oleid.format.container', 'container', '*', 'info', False,
             'Observed container format'),
        Rule('oleid.metadata.application', 'appname', '*', 'info', False,
             'Application name from document properties'),
        Rule('oleid.metadata.codepage', 'codepage', '*', 'info', False,
             'Properties code page'),
        Rule('oleid.metadata.author', 'author', '*', 'info', False,
             'Author from document properties'),
        Rule('oleid.default', '*', '*', 'observed', None,
             'Fallback: preserve the observed risk'),
    ]


DEFAULT_POLICY = Policy(
    DEFAULT_POLICY_NAME,
    DEFAULT_POLICY_VERSION,
    default_rules(),
    'Offline OleID classification used for reproducible attachment decisions',
)


def coerce_policy(policy):
    if policy is None:
        return DEFAULT_POLICY
    if isinstance(policy, Policy):
        return policy
    if isinstance(policy, dict):
        return Policy.from_dict(policy)
    raise TypeError('policy must be a Policy, a dict or None')


# ---------------------------------------------------------------------------
# Observations and reports
# ---------------------------------------------------------------------------

LEGACY_ID_ALIASES = {
    'objectpool': 'ObjectPool',
    'object_pool': 'ObjectPool',
    'external_relationships': 'ext_rels',
    'external_rel': 'ext_rels',
    'vba_macros': 'vba',
    'xlm_macros': 'xlm',
    'flash_objects': 'flash',
    'encrypted_file': 'encrypted',
    'file_type': 'ftype',
}


def canonical_indicator_id(indicator_id):
    if indicator_id is None:
        return 'unknown'
    text = str(indicator_id)
    return LEGACY_ID_ALIASES.get(text.lower(), text)


class Observation(object):
    """A single offline observation and the rule that classified it."""

    def __init__(self, indicator_id, name, value, risk, description='',
                 rule='', severity='none', decisive=False):
        self.id = canonical_indicator_id(indicator_id)
        self.name = name or self.id
        self.value = json_safe(value)
        self.risk = normalize_risk(risk)
        self.description = description or ''
        self.rule = rule
        self.severity = normalize_risk(severity)
        self.decisive = bool(decisive)

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'value': self.value,
            'risk': self.risk,
            'severity': self.severity,
            'rule': self.rule,
            'decisive': self.decisive,
            'description': self.description,
        }

    def decision_input(self):
        return {
            'id': self.id,
            'name': self.name,
            'value': self.value,
            'risk': self.risk,
            'severity': self.severity,
            'rule': self.rule,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            data.get('id'),
            data.get('name'),
            data.get('value'),
            data.get('risk', data.get('observed_risk', 'unknown')),
            data.get('description', ''),
            data.get('rule', ''),
            data.get('severity', data.get('risk', 'unknown')),
            data.get('decisive', risk_rank(data.get('severity',
                                                  data.get('risk'))) > 0),
        )


def observations_from_indicators(indicators, policy=None):
    policy = coerce_policy(policy)
    observations = []
    for indicator in indicators:
        rule, severity, decisive = policy.evaluate(indicator.id,
                                                   indicator.risk)
        observations.append(Observation(
            indicator.id,
            indicator.name,
            indicator.value,
            indicator.risk,
            indicator.description,
            rule.id,
            severity,
            decisive,
        ))
    observations.sort(key=lambda item: item.id)
    return observations


class RiskReport(object):
    """An immutable-in-practice, serializable risk decision."""

    def __init__(self, subject, observations, policy=None, generator=None,
                 schema_version=SCHEMA_VERSION, migration=None):
        self.subject = subject or {}
        self.observations = sorted(observations, key=lambda item: item.id)
        self.policy = coerce_policy(policy)
        self.generator = generator or {'name': 'oletools', 'version': 'unknown'}
        self.schema_version = schema_version
        self.migration = migration
        self.decision = self._build_decision()

    def _build_decision(self):
        contributors = [item for item in self.observations if item.decisive]
        contributors.sort(key=lambda item: (-risk_rank(item.severity),
                                            item.id))
        level = contributors[0].severity if contributors else 'none'
        if level not in DECISION_LEVELS:
            level = 'unknown'
        return {
            'level': level,
            'rank': risk_rank(level),
            'contributors': [item.decision_input()
                             for item in contributors],
        }

    def to_dict(self):
        data = {
            'schema': SCHEMA,
            'schema_version': self.schema_version,
            'generator': json_safe(self.generator),
            'policy': self.policy.to_dict(),
            'subject': json_safe(self.subject),
            'decision': json_safe(self.decision),
            'observations': [item.to_dict() for item in self.observations],
        }
        if self.migration:
            data['migration'] = json_safe(self.migration)
        return data

    def fingerprint(self):
        return hashlib.sha256(canonical_json(self.to_dict())
                              .encode('utf-8')).hexdigest()

    @classmethod
    def from_observations(cls, observations, subject, policy=None,
                          generator=None):
        return cls(subject, observations, policy, generator)

    @classmethod
    def from_indicators(cls, indicators, subject, policy=None, generator=None):
        policy = coerce_policy(policy)
        return cls(subject,
                   observations_from_indicators(indicators, policy),
                   policy, generator)

    @classmethod
    def from_dict(cls, data):
        policy = Policy.from_dict(data['policy']) if data.get('policy') \
            else DEFAULT_POLICY
        observations = [Observation.from_dict(item)
                        for item in data.get('observations', [])]
        return cls(
            data.get('subject', {}),
            observations,
            policy,
            data.get('generator'),
            data.get('schema_version', SCHEMA_VERSION),
            data.get('migration'),
        )


def build_report(filename=None, data=None, policy=None):
    """Run OleID offline and return a :class:`RiskReport`."""
    from oletools import oleid
    policy = coerce_policy(policy)
    if data is None:
        if filename is None:
            raise ValueError('build_report needs a filename or data')
        with open(filename, 'rb') as handle:
            data = handle.read()
    oleid_instance = oleid.OleID(filename=filename, data=data)
    indicators = oleid_instance.check()
    return RiskReport.from_indicators(
        indicators,
        make_subject(filename, data),
        policy,
        {'name': 'oletools.oleid', 'version': oleid.__version__},
    )


# ---------------------------------------------------------------------------
# Persistence and migration
# ---------------------------------------------------------------------------

def read_report(path):
    with open(path, 'r') as handle:
        return json.load(handle)


def write_report(report, path):
    report = migrate_report(report)
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, 'w') as handle:
        json.dump(report.to_dict(), handle, indent=2, sort_keys=True)
        handle.write('\n')
    return path


def _legacy_indicator_rows(data):
    if isinstance(data, list):
        return data
    for key in ('indicators', 'observations', 'results'):
        value = data.get(key)
        if isinstance(value, list):
            return value
    return []


def _legacy_observation(row):
    if isinstance(row, (list, tuple)):
        values = list(row) + [None, None, None, None]
        return {
            'id': values[0],
            'value': values[1],
            'risk': values[2],
            'description': values[3] or '',
            'name': values[0],
        }
    if isinstance(row, dict):
        return {
            'id': row.get('id', row.get('indicator_id',
                                        row.get('indicator', row.get('name')))),
            'name': row.get('name', row.get('label')),
            'value': row.get('value'),
            'risk': row.get('risk', row.get('observed_risk',
                                            row.get('severity'))),
            'description': row.get('description', ''),
        }
    return {'id': 'unknown', 'value': row, 'risk': 'unknown'}


def migrate_report(report):
    """Return a current-schema :class:`RiskReport`.

    Accepted inputs are a RiskReport, a current or legacy report dict, or a
    path to either.  Migration is read-only: the source file is never
    rewritten, so archived evidence remains untouched.
    """
    if isinstance(report, RiskReport):
        if report.schema_version == SCHEMA_VERSION:
            return report
        data = report.to_dict()
    elif isinstance(report, dict):
        data = report
    elif isinstance(report, str):
        data = read_report(report)
    else:
        raise TypeError('unsupported report type: %r' % type(report))

    if (data.get('schema') == SCHEMA and
            str(data.get('schema_version')) == SCHEMA_VERSION):
        return RiskReport.from_dict(data)
    if (str(data.get('schema_version')) == SCHEMA_VERSION and
            isinstance(data.get('observations'), list) and
            data.get('policy')):
        return RiskReport.from_dict(data)

    source_version = str(data.get('schema_version',
                                  data.get('version', 'legacy')))
    subject = data.get('subject')
    if not isinstance(subject, dict):
        subject = {
            'name': data.get('filename', data.get('file', '<legacy>')),
            'sha256': data.get('sha256'),
            'size': data.get('size'),
        }
    generator = data.get('generator') or {
        'name': 'legacy-report',
        'version': source_version,
    }

    observations = []
    policy_data = data.get('policy')
    structured = (isinstance(policy_data, dict) and
                  isinstance(data.get('observations'), list))
    if structured:
        # Near-current report with a policy snapshot: keep the recorded rule
        # outcomes and only fill fields that the older schema did not have.
        policy = Policy.from_dict(policy_data)
        for row in data.get('observations', []):
            if isinstance(row, dict) and ('rule' in row or
                                          'severity' in row):
                item = Observation.from_dict(row)
                item.id = canonical_indicator_id(item.id)
                if not item.rule:
                    rule, severity, decisive = policy.evaluate(item.id,
                                                               item.risk)
                    item.rule = rule.id
                    item.severity = severity
                    item.decisive = decisive
                observations.append(item)
            else:
                raw = _legacy_observation(row)
                indicator_id = canonical_indicator_id(raw.get('id'))
                rule, severity, decisive = policy.evaluate(indicator_id,
                                                           raw.get('risk'))
                observations.append(Observation(
                    indicator_id, raw.get('name'), raw.get('value'),
                    raw.get('risk'), raw.get('description'), rule.id,
                    severity, decisive))
        migration = {
            'from': source_version,
            'to': SCHEMA_VERSION,
            'policy_preserved': True,
            'notes': [
                'policy snapshot preserved',
                'observation IDs and rule outcomes carried forward',
            ],
        }
    else:
        policy = DEFAULT_POLICY
        for row in _legacy_indicator_rows(data):
            raw = _legacy_observation(row)
            indicator_id = canonical_indicator_id(raw.get('id'))
            rule, severity, decisive = policy.evaluate(indicator_id,
                                                       raw.get('risk'))
            observations.append(Observation(
                indicator_id, raw.get('name'), raw.get('value'),
                raw.get('risk'), raw.get('description'), rule.id,
                severity, decisive))
        migration = {
            'from': source_version,
            'to': SCHEMA_VERSION,
            'policy_assumed': True,
            'notes': [
                'legacy indicator rows mapped to stable observation IDs',
                'classification re-evaluated with policy %s %s' %
                (policy.name, policy.version),
            ],
        }
    return RiskReport(subject, observations, policy, generator,
                      SCHEMA_VERSION, migration)


def load_report(path):
    return migrate_report(read_report(path))


def archive_report(report, directory):
    """Store a report under its fingerprint without ever overwriting it."""
    report = migrate_report(report)
    if not os.path.isdir(directory):
        os.makedirs(directory)
    fingerprint = report.fingerprint()
    path = os.path.join(directory, '%s.json' % fingerprint)
    created = False
    if not os.path.exists(path):
        write_report(report, path)
        created = True

    index_path = os.path.join(directory, 'index.json')
    index = {}
    if os.path.exists(index_path):
        try:
            with open(index_path, 'r') as handle:
                index = json.load(handle)
        except ValueError:
            index = {}
    if fingerprint not in index:
        index[fingerprint] = {
            'path': os.path.basename(path),
            'subject': report.subject,
            'decision': report.decision['level'],
            'policy': {
                'name': report.policy.name,
                'version': report.policy.version,
                'fingerprint': report.policy.fingerprint,
            },
            'archived_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                         time.gmtime()),
        }
        with open(index_path, 'w') as handle:
            json.dump(index, handle, indent=2, sort_keys=True)
            handle.write('\n')
    return path, created


# ---------------------------------------------------------------------------
# Comparison and attribution
# ---------------------------------------------------------------------------

def _report_from_any(value):
    return migrate_report(value)


def _diff_rule_snapshots(old_policy, new_policy):
    old_rules = dict((rule['id'], rule)
                     for rule in old_policy.to_dict().get('rules', []))
    new_rules = dict((rule['id'], rule)
                     for rule in new_policy.to_dict().get('rules', []))
    added = sorted(set(new_rules) - set(old_rules))
    removed = sorted(set(old_rules) - set(new_rules))
    changed = []
    for rule_id in sorted(set(old_rules) & set(new_rules)):
        for field in ('indicator', 'when_risk', 'severity', 'decisive'):
            old_value = old_rules[rule_id].get(field)
            new_value = new_rules[rule_id].get(field)
            if old_value != new_value:
                changed.append({
                    'rule': rule_id,
                    'field': field,
                    'old': old_value,
                    'new': new_value,
                })
    return {'added': added, 'removed': removed, 'changed': changed}


def compare_reports(old, new):
    """Compare two reports and attribute every decision-relevant change."""
    old = _report_from_any(old)
    new = _report_from_any(new)

    old_obs = dict((item.id, item) for item in old.observations)
    new_obs = dict((item.id, item) for item in new.observations)

    added = [new_obs[key].to_dict()
             for key in sorted(set(new_obs) - set(old_obs))]
    removed = [old_obs[key].to_dict()
               for key in sorted(set(old_obs) - set(new_obs))]
    changed = []
    for key in sorted(set(old_obs) & set(new_obs)):
        old_item = old_obs[key]
        new_item = new_obs[key]
        fields = {}
        for field in ('name', 'value', 'risk', 'severity', 'rule',
                      'decisive'):
            old_value = getattr(old_item, field)
            new_value = getattr(new_item, field)
            if old_value != new_value:
                fields[field] = {'old': old_value, 'new': new_value}
        if fields:
            changed.append({
                'id': key,
                'name': new_item.name,
                'rule': new_item.rule or old_item.rule,
                'fields': fields,
            })

    old_contributors = old.decision['contributors']
    new_contributors = new.decision['contributors']
    old_contributor_map = dict((item['id'], item)
                               for item in old_contributors)
    new_contributor_map = dict((item['id'], item)
                               for item in new_contributors)
    contributor_added = sorted(set(new_contributor_map) -
                               set(old_contributor_map))
    contributor_removed = sorted(set(old_contributor_map) -
                                 set(new_contributor_map))
    contributor_changed = []
    for key in sorted(set(old_contributor_map) & set(new_contributor_map)):
        old_item = old_contributor_map[key]
        new_item = new_contributor_map[key]
        fields = {}
        if old_item['severity'] != new_item['severity']:
            fields['severity'] = {'old': old_item['severity'],
                                  'new': new_item['severity']}
        if old_item['rule'] != new_item['rule']:
            fields['rule'] = {'old': old_item['rule'],
                              'new': new_item['rule']}
        if fields:
            item = {'id': key, 'fields': fields}
            item.update(fields)
            contributor_changed.append(item)

    rule_changes = _diff_rule_snapshots(old.policy, new.policy)
    policy_name_changed = old.policy.name != new.policy.name
    policy_version_changed = old.policy.version != new.policy.version
    policy_content_changed = (old.policy.fingerprint !=
                              new.policy.fingerprint)

    decision_level_changed = (old.decision['level'] !=
                              new.decision['level'])
    candidate_rules = set(item['rule'] for item in changed if item['rule'])
    candidate_rules.update(item['rule'] for item in old_contributors
                           if item.get('rule'))
    candidate_rules.update(item['rule'] for item in new_contributors
                           if item.get('rule'))

    attribution = []
    seen_attribution = set()
    for item in changed:
        fields = item['fields']
        relevant = ('severity', 'decisive', 'rule')
        affects = any(field in fields for field in relevant)
        affects_contributor = (item['id'] in old_contributor_map or
                               item['id'] in new_contributor_map)
        if affects and affects_contributor:
            details = []
            for field in relevant:
                if field in fields:
                    details.append('%s %s -> %s' %
                                   (field, fields[field]['old'],
                                    fields[field]['new']))
            attribution.append({
                'kind': 'observation',
                'id': item['id'],
                'name': item['name'],
                'rule': item['rule'],
                'detail': '; '.join(details),
                'decision_before': old.decision['level'],
                'decision_after': new.decision['level'],
            })
            seen_attribution.add(('observation', item['id']))
    for key in contributor_added:
        if ('observation', key) in seen_attribution:
            continue
        item = new_obs[key]
        attribution.append({
            'kind': 'observation',
            'id': item.id,
            'name': item.name,
            'rule': item.rule,
            'detail': 'observation entered the decision as %s' % item.severity,
            'decision_before': old.decision['level'],
            'decision_after': new.decision['level'],
        })
        seen_attribution.add(('observation', key))
    for key in contributor_removed:
        if ('observation', key) in seen_attribution:
            continue
        item = old_obs[key]
        attribution.append({
            'kind': 'observation',
            'id': item.id,
            'name': item.name,
            'rule': item.rule,
            'detail': 'observation left the decision (was %s)' %
                      item.severity,
            'decision_before': old.decision['level'],
            'decision_after': new.decision['level'],
        })
        seen_attribution.add(('observation', key))
    for item in rule_changes['changed']:
        if (item['field'] in ('severity', 'decisive') and
                item['rule'] in candidate_rules):
            attribution.append({
                'kind': 'policy_rule',
                'rule': item['rule'],
                'detail': '%s %s -> %s' %
                          (item['field'], item['old'], item['new']),
                'decision_before': old.decision['level'],
                'decision_after': new.decision['level'],
            })
    if decision_level_changed and not attribution and policy_content_changed:
        attribution.append({
            'kind': 'policy',
            'rule': '',
            'detail': 'policy snapshot changed without a single '
                      'observation-level rule difference',
            'decision_before': old.decision['level'],
            'decision_after': new.decision['level'],
        })

    decision = {
        'old': old.decision['level'],
        'new': new.decision['level'],
        'level_changed': decision_level_changed,
        'changed': (decision_level_changed or
                    bool(contributor_added) or bool(contributor_removed) or
                    bool(contributor_changed)),
        'contributors_added': contributor_added,
        'contributors_removed': contributor_removed,
        'contributors_changed': contributor_changed,
    }

    policy = {
        'old': {'name': old.policy.name, 'version': old.policy.version,
                'fingerprint': old.policy.fingerprint},
        'new': {'name': new.policy.name, 'version': new.policy.version,
                'fingerprint': new.policy.fingerprint},
        'name_changed': policy_name_changed,
        'version_changed': policy_version_changed,
        'content_changed': policy_content_changed,
        'rules': rule_changes,
    }

    generator = {
        'old': old.generator,
        'new': new.generator,
        'changed': old.generator != new.generator,
    }

    subject_changed = (old.subject.get('sha256') !=
                       new.subject.get('sha256'))
    any_change = (decision['changed'] or subject_changed or bool(added) or
                  bool(removed) or bool(changed) or policy_content_changed or
                  policy_version_changed or policy_name_changed)
    return {
        'subject': {
            'same': not subject_changed,
            'changed': subject_changed,
            'old': old.subject,
            'new': new.subject,
        },
        'decision': decision,
        'policy': policy,
        'generator': generator,
        'observations': {
            'added': added,
            'removed': removed,
            'changed': changed,
        },
        'attribution': attribution,
        'changed': any_change,
    }


def format_diff(diff):
    """Render a comparison as a short, review-friendly text block."""
    lines = []
    lines.append('Subject: %s -> %s (%s)' % (
        diff['subject']['old'].get('name', '<unknown>'),
        diff['subject']['new'].get('name', '<unknown>'),
        'same content' if diff['subject']['same'] else 'content changed'))
    lines.append('Decision: %s -> %s' % (diff['decision']['old'],
                                         diff['decision']['new']))
    lines.append('Policy: %s %s -> %s %s%s%s' % (
        diff['policy']['old']['name'], diff['policy']['old']['version'],
        diff['policy']['new']['name'], diff['policy']['new']['version'],
        ' (version changed)' if diff['policy']['version_changed'] else '',
        ' (rule snapshot changed)' if diff['policy']['content_changed'] and
        not diff['policy']['version_changed'] else ''))
    if diff.get('generator', {}).get('changed'):
        lines.append('Scanner: %s %s -> %s %s' % (
            diff['generator']['old'].get('name'),
            diff['generator']['old'].get('version'),
            diff['generator']['new'].get('name'),
            diff['generator']['new'].get('version')))

    rule_changes = diff['policy']['rules']
    total_rule_changes = (len(rule_changes['added']) +
                          len(rule_changes['removed']) +
                          len(rule_changes['changed']))
    if total_rule_changes:
        lines.append('Rule changes (%d):' % total_rule_changes)
        for rule_id in rule_changes['added']:
            lines.append('  + %s (added)' % rule_id)
        for rule_id in rule_changes['removed']:
            lines.append('  - %s (removed)' % rule_id)
        for item in rule_changes['changed']:
            lines.append('  ~ %s: %s %s -> %s' % (
                item['rule'], item['field'], item['old'], item['new']))

    changed_obs = diff['observations']['changed']
    if (changed_obs or diff['observations']['added'] or
            diff['observations']['removed']):
        lines.append('Observation changes:')
        for item in diff['observations']['added']:
            lines.append('  + %s' % item['id'])
        for item in diff['observations']['removed']:
            lines.append('  - %s' % item['id'])
        for item in changed_obs:
            fields = ', '.join('%s %s -> %s' % (
                field, value['old'], value['new'])
                for field, value in sorted(item['fields'].items()))
            lines.append('  ~ %s [%s]: %s' %
                         (item['id'], item['rule'], fields))

    contributors = diff['decision']
    if (contributors['contributors_added'] or
            contributors['contributors_removed'] or
            contributors['contributors_changed']):
        lines.append('Decision inputs:')
        for item in contributors['contributors_added']:
            lines.append('  + %s' % item)
        for item in contributors['contributors_removed']:
            lines.append('  - %s' % item)
        for item in contributors['contributors_changed']:
            details = []
            if 'severity' in item:
                details.append('severity %s -> %s' % (
                    item['severity']['old'], item['severity']['new']))
            if 'rule' in item:
                details.append('rule %s -> %s' % (
                    item['rule']['old'], item['rule']['new']))
            lines.append('  ~ %s: %s' % (item['id'], ', '.join(details)))

    if diff['attribution']:
        lines.append('Attribution:')
        for item in diff['attribution']:
            if item['kind'] == 'observation':
                lines.append('  - observation %s [%s]: %s (decision %s -> %s)'
                             % (item['id'], item['rule'], item['detail'],
                                item['decision_before'],
                                item['decision_after']))
            elif item['kind'] == 'policy_rule':
                lines.append('  - policy rule %s: %s (decision %s -> %s)'
                             % (item['rule'], item['detail'],
                                item['decision_before'],
                                item['decision_after']))
            else:
                lines.append('  - policy: %s (decision %s -> %s)'
                             % (item['detail'], item['decision_before'],
                                item['decision_after']))
    if not diff['changed']:
        lines.append('No changes.')
    return '\n'.join(lines)


def explain_decision(report):
    """Return only the observations that actually drove the decision."""
    report = migrate_report(report)
    lines = ['Decision: %s' % report.decision['level']]
    contributors = report.decision['contributors']
    if not contributors:
        lines.append('No observation contributed to the decision.')
        return '\n'.join(lines)
    lines.append('Observations that affected the decision (%d):' %
                 len(contributors))
    for item in contributors:
        lines.append('  - %s [%s] severity=%s value=%s: %s' % (
            item['id'], item['rule'], item['severity'], item['value'],
            next((obs.description for obs in report.observations
                  if obs.id == item['id']), '')))
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _load_or_build(path, policy):
    if path.endswith('.json') or path.endswith('.report'):
        return load_report(path)
    return build_report(path, policy=policy)


def _print_report(report, show_all=False):
    print('Report: %s sha256=%s' % (report.subject.get('name'),
                                     report.subject.get('sha256')))
    print('Policy: %s %s (fingerprint %s)' % (
        report.policy.name, report.policy.version,
        report.policy.fingerprint[:16]))
    print(explain_decision(report))
    if show_all:
        print('All observations (%d):' % len(report.observations))
        for item in report.observations:
            print('  - %s [%s] risk=%s severity=%s value=%s' % (
                item.id, item.rule, item.risk, item.severity, item.value))
    else:
        hidden = len(report.observations) - len(
            report.decision['contributors'])
        if hidden:
            print('(%d non-decision observations hidden, use --all)' % hidden)
    print('Fingerprint: %s' % report.fingerprint())


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Reproducible, rule-attributed OleID risk reports')
    subparsers = parser.add_subparsers(dest='command')

    scan = subparsers.add_parser('scan', help='scan files and print a report')
    scan.add_argument('files', nargs='+', metavar='FILE')
    scan.add_argument('--policy', help='policy JSON file')
    scan.add_argument('--json', action='store_true', help='print JSON')
    scan.add_argument('--all', action='store_true',
                      help='show observations that did not affect the decision')
    scan.add_argument('--out', help='write report JSON to this path')
    scan.add_argument('--archive', help='archive reports in this directory')

    archive = subparsers.add_parser('archive', help='archive reports')
    archive.add_argument('files', nargs='+', metavar='FILE')
    archive.add_argument('--dir', required=True, help='archive directory')
    archive.add_argument('--policy', help='policy JSON file')

    compare = subparsers.add_parser('compare', help='compare two reports')
    compare.add_argument('old', help='old report JSON')
    compare.add_argument('new', help='new report JSON or document')
    compare.add_argument('--policy', help='policy for a new document scan')
    compare.add_argument('--json', action='store_true', help='print JSON')

    policy_parser = subparsers.add_parser('policy',
                                          help='print the default policy')
    policy_parser.add_argument('--json', action='store_true',
                               help='print JSON')

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2

    if args.command == 'policy':
        if args.json:
            print(json.dumps(DEFAULT_POLICY.to_dict(), indent=2,
                             sort_keys=True))
        else:
            print('%s %s' % (DEFAULT_POLICY.name, DEFAULT_POLICY.version))
            for rule in DEFAULT_POLICY.rules:
                print('  %-45s %-12s %-10s -> %s' % (
                    rule.id, rule.indicator, rule.when_risk, rule.severity))
        return 0

    policy = Policy.load(args.policy) if args.policy else DEFAULT_POLICY

    if args.command == 'scan':
        reports = [build_report(path, policy=policy) for path in args.files]
        if args.out:
            if len(reports) != 1:
                parser.error('--out can only be used with one file')
            write_report(reports[0], args.out)
        if args.archive:
            for report in reports:
                path, created = archive_report(report, args.archive)
                if not args.json:
                    print('%s %s' % ('archived' if created else 'already archived',
                                     path))
        if args.json:
            payload = [report.to_dict() for report in reports]
            print(json.dumps(payload[0] if len(payload) == 1 else payload,
                             indent=2, sort_keys=True))
        else:
            for index, report in enumerate(reports):
                if index:
                    print('')
                _print_report(report, args.all)
        return 0

    if args.command == 'archive':
        for path in args.files:
            report = _load_or_build(path, policy)
            archived, created = archive_report(report, args.dir)
            print('%s %s' % ('archived' if created else 'already archived',
                             archived))
        return 0

    if args.command == 'compare':
        old_report = _load_or_build(args.old, policy)
        new_report = _load_or_build(args.new, policy)
        diff = compare_reports(old_report, new_report)
        if args.json:
            print(json.dumps(diff, indent=2, sort_keys=True))
        else:
            print(format_diff(diff))
        return 0

    return 2


if __name__ == '__main__':
    sys.exit(main())
