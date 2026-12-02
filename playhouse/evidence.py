"""
Independent evidence projection for legal-case audit.

When a user closes their account ("销户"), the live identity profile and its
personal data must be deleted.  Events that were preserved *before* the
deletion still have to be readable per legal case, and their attribution at
the time of the event must remain reconstructable without keeping the full
identity record.

This module therefore projects the minimum information needed for case review
into a set of tables that are deliberately independent of the live tables:

* ``IdentitySnapshot`` -- one row per historical identity (a historical user
  id), storing only the display name plus an explicit state that
  distinguishes early incomplete data from a lawful account closure.
* ``EventEvidence`` -- the minimum event facts captured before deletion, with
  no personal fields.  Rows written by older archive versions may lack the
  newer fields; such rows remain verifiable.
* ``LegalCase`` / ``CaseEventLink`` -- cases and their read-only association
  with evidence events, so a case keeps working after the live user is gone.

All projection writes happen inside a single transaction so a failure never
leaves a half-projected identity.  Reads are anchored on the case link:
depth 0 joins only case/evidence facts, while depth 1 adds at most one
bounded identity-snapshot hop and never traverses further relations.
"""
from peewee import *


# ---------------------------------------------------------------------------
# Explicit attribution states.
#
# The state is stored on the *snapshot*, never derived from whether a live
# profile happens to exist, so a historical answer stays stable after the fact.
# ---------------------------------------------------------------------------

#: Historical identity was never fully collected: the archive itself is
#: incomplete.  This is a data-quality condition, not a privacy action.
STATE_INCOMPLETE = 'incomplete'

#: The account was closed lawfully; personal data was erased on request.
STATE_ACCOUNT_CLOSED = 'account_closed'

#: The identity is still attached to a live profile (projection captured but
#: the account has not been closed yet).
STATE_LIVE = 'live'

#: Legacy archive rows written before the state column existed.
STATE_LEGACY = 'legacy'


class _EvidenceBase(Model):
    class Meta:
        database = DatabaseProxy()


class UserProfile(_EvidenceBase):
    """Live identity row. Holds the personal fields that must be erased."""
    display_name = CharField()
    email = CharField()
    national_id = CharField()
    created_at = IntegerField()


class LiveEvent(_EvidenceBase):
    """Live event stream row. Deleted together with the profile."""
    actor = ForeignKeyField(UserProfile, backref='events',
                            on_delete='CASCADE')
    event_type = CharField()
    occurred_at = IntegerField()
    payload = TextField(default='')


class IdentitySnapshot(_EvidenceBase):
    """
    Minimum identity projection, keyed by the *historical* user id.

    Multiple historical ids that resolved to the same display name produce
    separate snapshot rows, so same-name people never collapse into one
    identity.  Only the non-personal display name is retained.
    """
    historical_user_id = IntegerField(unique=True)
    display_name = CharField()
    # Nullable so rows restored from archives that pre-date attribution
    # state remain representable; reads turn NULL into STATE_LEGACY.
    state = CharField(default=STATE_INCOMPLETE, null=True)
    # Version of the projection that wrote the row; legacy archives may have
    # rows pre-dating this column entirely (handled as STATE_LEGACY on read).
    schema_version = IntegerField(default=1, null=True)
    captured_at = IntegerField()
    closed_at = IntegerField(null=True)


class EventEvidence(_EvidenceBase):
    """
    Minimum event facts captured before any erasure.

    ``identity_snapshot`` is nullable on purpose: legacy archives that lack
    the newer columns/relation still have to remain inspectable, and the read
    model reports them explicitly instead of guessing an owner.
    """
    event_ref = CharField(unique=True)
    # Internal link back to the live event's primary key, used only to keep
    # attribution anchored while erasing the live row. Not a personal field.
    source_event_id = IntegerField(null=True)
    identity_snapshot = ForeignKeyField(IdentitySnapshot, null=True,
                                        backref='events',
                                        on_delete='RESTRICT')
    event_type = CharField()
    occurred_at = IntegerField()
    # Free-form evidence detail. Never stores personal fields.
    detail = TextField(default='')
    schema_version = IntegerField(default=1, null=True)
    captured_at = IntegerField()


class LegalCase(_EvidenceBase):
    case_no = CharField(unique=True)
    opened_at = IntegerField()


class CaseEventLink(_EvidenceBase):
    """Many-to-many between cases and evidence events (read-only evidence)."""
    case = ForeignKeyField(LegalCase, backref='links', on_delete='CASCADE')
    event = ForeignKeyField(EventEvidence, backref='case_links',
                            on_delete='RESTRICT')

    class Meta:
        indexes = ((('case', 'event'), True),)


EVIDENCE_MODELS = [
    UserProfile,
    LiveEvent,
    IdentitySnapshot,
    EventEvidence,
    LegalCase,
    CaseEventLink,
]

# Fields that belong to the live profile and must never leak through a
# projection read.  ``display_name`` is intentionally not listed: it is the
# single non-personal label retained for attribution.
PERSONAL_FIELDS = ('email', 'national_id')


class EvidenceStore(object):
    """
    Service facade that owns the projection tables and the case read model.

    :param Database database: any Peewee database. The evidence models are
        bound to it for the lifetime of the store.
    """

    def __init__(self, database):
        self.database = database
        proxy = EVIDENCE_MODELS[0]._meta.database
        if isinstance(proxy, DatabaseProxy):
            proxy.initialize(database)
        else:  # pragma: no cover - models always ship with a proxy.
            database.bind(EVIDENCE_MODELS)
        self.read_model = CaseReadModel(database)

    def create_tables(self):
        self.database.create_tables(EVIDENCE_MODELS, safe=True)

    def drop_tables(self):
        self.database.drop_tables(EVIDENCE_MODELS, safe=True)

    # -- projection writes --------------------------------------------------

    def _ensure_snapshot(self, historical_user_id, display_name, state,
                         now):
        """Idempotent snapshot lookup/create without engine-specific upserts."""
        snapshot = (IdentitySnapshot
                    .select()
                    .where(IdentitySnapshot.historical_user_id ==
                           historical_user_id)
                    .first())
        if snapshot is None:
            snapshot = IdentitySnapshot.create(
                historical_user_id=historical_user_id,
                display_name=display_name,
                state=state,
                captured_at=now)
        return snapshot

    def capture_event(self, live_event, now, complete=True):
        """
        Project one live event into independent evidence, inside a
        transaction together with its identity snapshot.

        ``complete`` mirrors the quality of the historical source data: a
        ``False`` value records a STATE_INCOMPLETE snapshot so a missing
        association can later be told apart from a lawful closure.
        """
        profile = live_event.actor
        state = STATE_LIVE if complete else STATE_INCOMPLETE
        with self.database.atomic():
            snapshot = self._ensure_snapshot(profile.id, profile.display_name,
                                             state, now)
            evidence, created = EventEvidence.get_or_create(
                event_ref='evt-%s' % live_event.id,
                defaults={
                    'source_event_id': live_event.id,
                    'identity_snapshot': snapshot,
                    'event_type': live_event.event_type,
                    'occurred_at': live_event.occurred_at,
                    'detail': live_event.payload,
                    'captured_at': now,
                })
            if not created:
                evidence.identity_snapshot = snapshot
                evidence.save()
        return evidence

    def open_case(self, case_no, now):
        case, _ = LegalCase.get_or_create(case_no=case_no,
                                          defaults={'opened_at': now})
        return case

    def link_case_event(self, case, evidence):
        CaseEventLink.get_or_create(case=case, event=evidence)

    def close_account(self, user_id, now):
        """
        Lawfully erase a user's personal data while preserving prior evidence.

        Everything happens in one transaction: the retained snapshot is marked
        ``STATE_ACCOUNT_CLOSED`` and stripped of any personal context before
        live profile and its events are deleted.
        """
        with self.database.atomic():
            profile = UserProfile.get_by_id(user_id)
            snapshot = self._ensure_snapshot(profile.id, profile.display_name,
                                             STATE_ACCOUNT_CLOSED, now)
            snapshot.state = STATE_ACCOUNT_CLOSED
            snapshot.display_name = profile.display_name
            snapshot.closed_at = now
            snapshot.save()

            # Re-anchor orphan evidence that belongs to this historical
            # identity only; unrelated legacy orphans are never touched.
            own_event_ids = (LiveEvent
                             .select(LiveEvent.id)
                             .where(LiveEvent.actor == profile))
            (EventEvidence
             .update(identity_snapshot=snapshot)
             .where((EventEvidence.identity_snapshot.is_null())
                    & (EventEvidence.source_event_id.in_(own_event_ids)))
             .execute())

            # Personal data deletion: the live profile and its event stream
            # are removed. Evidence rows and case links are untouched.
            LiveEvent.delete().where(LiveEvent.actor == profile).execute()
            profile.delete_instance()
            return snapshot


class CaseReadModel(object):
    """
    Read-side queries for case reviewers.

    Every query is anchored on ``CaseEventLink`` and uses at most a
    single hop to the evidence row and a single bounded lookup to its
    identity snapshot. No query walks past that depth.
    """

    #: Maximum number of relation hops away from an evidence row. The read
    #: model asserts this instead of silently adding deeper joins.
    max_trace_depth = 1

    def __init__(self, database):
        self.database = database

    def _assert_depth(self, requested_depth):
        if requested_depth > self.max_trace_depth:
            raise ValueError(
                'Trace depth %s exceeds bounded maximum %s.' %
                (requested_depth, self.max_trace_depth))

    def read_case(self, case_no, trace_depth=1):
        """
        Return the attribution records for one case.

        Each record exposes only evidence facts plus the retained display-name
        label and an explicit attribution state. Personal fields are never
        present, and same-name identities stay separated by historical id.
        """
        self._assert_depth(trace_depth)
        if trace_depth == 0:
            # No identity hop at all: only evidence facts are exposed.
            query = self._build_case_query(case_no, include_identity=False)
            return [self._render(row, include_attribution=False)
                    for row in query]

        query = self._build_case_query(case_no, include_identity=True)
        return [self._render(row) for row in query]

    def _build_case_query(self, case_no, include_identity):
        selections = [CaseEventLink, EventEvidence, LegalCase]
        query = (CaseEventLink
                 .select(*(selections + ([IdentitySnapshot]
                                         if include_identity else [])))
                 .join(LegalCase, on=(CaseEventLink.case == LegalCase.id))
                 .switch(CaseEventLink)
                 .join(EventEvidence,
                       on=(CaseEventLink.event == EventEvidence.id)))
        if include_identity:
            query = (query
                     .join(IdentitySnapshot, join_type=JOIN.LEFT_OUTER,
                           on=(EventEvidence.identity_snapshot ==
                               IdentitySnapshot.id)))
        return (query
                .where(LegalCase.case_no == case_no)
                .order_by(EventEvidence.occurred_at, EventEvidence.id))

    def _render(self, link, include_attribution=True):
        evidence = link.event
        record = {
            'case_no': link.case.case_no,
            'event_ref': evidence.event_ref,
            'event_type': evidence.event_type,
            'occurred_at': evidence.occurred_at,
            'detail': evidence.detail,
            'schema_version': self._safe_int(evidence, 'schema_version'),
        }
        if include_attribution:
            snapshot = self._snapshot_for(evidence)
            if snapshot is None:
                attribution = {
                    'state': STATE_LEGACY,
                    'historical_user_id': None,
                    'display_name': None,
                    'reason': 'legacy archive without identity field',
                }
            else:
                attribution = {
                    'state': self._state_of(snapshot),
                    'historical_user_id': snapshot.historical_user_id,
                    'display_name': snapshot.display_name,
                    'reason': self._reason_for(snapshot),
                }
            record['attribution'] = attribution
        for forbidden in PERSONAL_FIELDS:
            if forbidden in record or (include_attribution and
                                       forbidden in attribution):
                raise RuntimeError(
                    'Personal field %r leaked into case projection.' %
                    forbidden)
        return record

    def _snapshot_for(self, evidence):
        try:
            snapshot = evidence.identity_snapshot
        except IdentitySnapshot.DoesNotExist:
            return None
        except OperationalError as exc:
            # Legacy stores may be missing the FK column/table entirely.
            if self._is_missing_relation_error(exc):
                return None
            raise
        if snapshot is not None and not isinstance(snapshot,
                                                   IdentitySnapshot):
            return None
        return snapshot

    @staticmethod
    def _is_missing_relation_error(exc):
        message = str(exc).lower()
        return 'no such column' in message or 'no such table' in message

    def _state_of(self, snapshot):
        # Legacy rows pre-date the state column: Peewee exposes the missing
        # column as None, or raises on stores where the column is absent.
        try:
            state = snapshot.state
        except OperationalError as exc:
            if not self._is_missing_relation_error(exc):
                raise
            state = None
        return state if state else STATE_LEGACY

    @staticmethod
    def _safe_int(instance, field_name):
        value = getattr(instance, field_name, None)
        return value if isinstance(value, int) else None

    @staticmethod
    def _reason_for(snapshot):
        try:
            state = snapshot.state
        except OperationalError as exc:
            if 'no such column' not in str(exc).lower():
                raise
            state = None
        if state == STATE_ACCOUNT_CLOSED:
            return 'personal data erased after lawful account closure'
        if state == STATE_INCOMPLETE:
            return 'historical source data incomplete'
        if state == STATE_LIVE:
            return 'identity attached to an active account'
        return 'legacy archive predating attribution state'
