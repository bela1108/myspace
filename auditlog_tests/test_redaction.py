from io import StringIO

from django.contrib.admin.sites import AdminSite
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.contrib.contenttypes.models import ContentType
from django.core.cache import cache
from django.core.management import call_command
from django.test import RequestFactory, TestCase, override_settings

from auditlog import get_logentry_model
from auditlog.admin import LogEntryAdmin
from auditlog.context import disable_auditlog
from auditlog.filters import ActorRedactionKeyFilter
from auditlog.redaction import (
    compute_redaction_key,
    get_redacted_actor_label,
    redact_actor,
)
from test_app.models import SimpleModel

User = get_user_model()
LogEntry = get_logentry_model()


def get_clue_permission():
    content_type = ContentType.objects.get_for_model(LogEntry)
    return Permission.objects.get(
        codename="view_actor_redaction_clue", content_type=content_type
    )


def make_user(username, email, first_name="Alice", last_name="Zhang"):
    return User.objects.create(
        username=username,
        email=email,
        first_name=first_name,
        last_name=last_name,
        password="secret",
    )


def make_entry(user=None, **kwargs):
    with disable_auditlog():
        obj = SimpleModel.objects.create(text="tracked")
    overrides = {
        "action": LogEntry.Action.UPDATE,
        "changes": {"text": ["", "tracked"]},
    }
    if user is not None:
        overrides.update(
            actor=user,
            actor_email=user.email,
            remote_addr="10.0.0.1",
            remote_port=4321,
        )
    overrides.update(kwargs)
    return LogEntry.objects.log_create(obj, **overrides)


class RedactionKeyTest(TestCase):
    def test_same_named_accounts_get_distinct_clues(self):
        alice_one = make_user("alice.one", "alice.one@example.com")
        alice_two = make_user("alice.two", "alice.two@example.com")

        key_one = compute_redaction_key(alice_one.pk, alice_one.email)
        key_two = compute_redaction_key(alice_two.pk, alice_two.email)

        self.assertNotEqual(key_one, key_two)

    def test_clue_depends_on_configured_salt(self):
        with override_settings(AUDITLOG_REDACTION_SALT="first-salt"):
            salted = compute_redaction_key(1, "a@example.com")

        with override_settings(AUDITLOG_REDACTION_SALT="other-salt"):
            self.assertNotEqual(salted, compute_redaction_key(1, "a@example.com"))


class RedactActorTest(TestCase):
    def setUp(self):
        self.alice_one = make_user("alice.one", "alice.one@example.com")
        self.alice_two = make_user("alice.two", "alice.two@example.com")

    def test_redaction_withdraws_identifiers_and_stamps_clue(self):
        entry = make_entry(self.alice_one)
        other = make_entry(self.alice_two)

        key, redacted = redact_actor(actor=self.alice_one)

        self.assertEqual(redacted, 1)
        self.assertEqual(
            key, compute_redaction_key(self.alice_one.pk, self.alice_one.email)
        )
        entry.refresh_from_db()
        self.assertIsNone(entry.actor)
        self.assertIsNone(entry.actor_email)
        self.assertIsNone(entry.remote_addr)
        self.assertIsNone(entry.remote_port)
        self.assertEqual(entry.actor_redaction_key, key)
        # The same-named account is untouched.
        other.refresh_from_db()
        self.assertEqual(other.actor, self.alice_two)
        self.assertIsNone(other.actor_redaction_key)

    def test_redaction_is_idempotent(self):
        make_entry(self.alice_one)
        make_entry(self.alice_one)

        key, redacted = redact_actor(actor=self.alice_one)
        self.assertEqual(redacted, 2)

        key_again, redacted_again = redact_actor(actor=self.alice_one)
        self.assertEqual(redacted_again, 0)
        self.assertEqual(key_again, key)
        self.assertEqual(LogEntry.objects.filter(actor_redaction_key=key).count(), 2)

    def test_redaction_batches_and_stays_idempotent(self):
        for _ in range(5):
            make_entry(self.alice_one)

        key, redacted = redact_actor(actor=self.alice_one, batch_size=2)
        self.assertEqual(redacted, 5)

        _, redacted_again = redact_actor(actor=self.alice_one, batch_size=2)
        self.assertEqual(redacted_again, 0)
        self.assertEqual(LogEntry.objects.filter(actor_redaction_key=key).count(), 5)

    def test_deleted_account_entry_is_redacted_by_approved_clue(self):
        ghost = make_user("ghost", "ghost@example.com")
        entry = make_entry(ghost)
        ghost_pk, ghost_email = ghost.pk, ghost.email
        ghost.delete()
        entry.refresh_from_db()
        self.assertIsNone(entry.actor)
        self.assertEqual(entry.actor_email, ghost_email)

        key, redacted = redact_actor(actor_pk=ghost_pk, actor_email=ghost_email)

        self.assertEqual(redacted, 1)
        entry.refresh_from_db()
        self.assertIsNone(entry.actor_email)
        self.assertEqual(entry.actor_redaction_key, key)
        # The clue is not mis-attributed to the same-named account.
        self.assertNotEqual(
            key, compute_redaction_key(self.alice_one.pk, self.alice_one.email)
        )
        self.assertEqual(list(LogEntry.objects.get_for_redaction_key(key)), [entry])

    def test_redaction_requires_identity(self):
        with self.assertRaises(ValueError):
            redact_actor()


class RedactionClueLookupTest(TestCase):
    def setUp(self):
        self.alice_one = make_user("alice.one", "alice.one@example.com")
        self.alice_two = make_user("alice.two", "alice.two@example.com")

    def test_clue_lookup_links_old_and_new_rows(self):
        old_entry = make_entry(self.alice_one)
        key, _ = redact_actor(actor=self.alice_one)
        # New rows keep arriving for the still-active account.
        new_entry = make_entry(self.alice_one)
        other = make_entry(self.alice_two)

        entries = LogEntry.objects.get_for_actor_clue(self.alice_one)

        self.assertIn(old_entry, entries)
        self.assertIn(new_entry, entries)
        self.assertNotIn(other, entries)
        # Redacting again catches the new row under the same clue.
        _, redacted = redact_actor(actor=self.alice_one)
        self.assertEqual(redacted, 1)
        self.assertEqual(LogEntry.objects.get_for_redaction_key(key).count(), 2)

    def test_clue_lookup_never_matches_same_named_account(self):
        entry_one = make_entry(self.alice_one)
        entry_two = make_entry(self.alice_two)
        redact_actor(actor=self.alice_one)

        key_two = compute_redaction_key(self.alice_two.pk, self.alice_two.email)

        self.assertEqual(list(LogEntry.objects.get_for_redaction_key(key_two)), [])
        self.assertEqual(
            list(LogEntry.objects.get_for_actor_clue(self.alice_two)),
            [entry_two],
        )
        self.assertEqual(
            list(
                LogEntry.objects.get_for_redaction_key(
                    compute_redaction_key(self.alice_one.pk, self.alice_one.email)
                )
            ),
            [entry_one],
        )

    def test_empty_clue_returns_no_entries(self):
        make_entry(self.alice_one)
        self.assertEqual(LogEntry.objects.get_for_redaction_key("").count(), 0)
        self.assertEqual(LogEntry.objects.get_for_redaction_key(None).count(), 0)
        self.assertEqual(LogEntry.objects.get_for_actor_clue(None).count(), 0)

    def test_normal_list_keeps_order_and_changed_objects(self):
        first = make_entry(self.alice_one)
        second = make_entry(self.alice_two)
        third = make_entry(self.alice_one)
        redact_actor(actor=self.alice_one)

        entries = list(LogEntry.objects.all())

        self.assertEqual(entries, [third, second, first])
        for entry in entries:
            self.assertEqual(entry.object_repr, "tracked")
            self.assertEqual(entry.changes_dict, {"text": ["", "tracked"]})


class RedactionDisplayTest(TestCase):
    def setUp(self):
        self.alice = make_user("alice.one", "alice.one@example.com")
        self.entry = make_entry(self.alice)

    def test_actor_display(self):
        self.assertEqual(self.entry.actor_display, str(self.alice))

        redact_actor(actor=self.alice)
        self.entry.refresh_from_db()

        self.assertEqual(self.entry.actor_display, "redacted")
        self.assertNotIn(self.entry.actor_redaction_key, self.entry.actor_display)

    def test_actor_display_system(self):
        entry = make_entry()
        self.assertEqual(entry.actor_display, "system")

    @override_settings(AUDITLOG_REDACTED_ACTOR_LABEL="withdrawn")
    def test_display_cache_is_refreshed_after_redaction(self):
        key = compute_redaction_key(self.alice.pk, self.alice.email)
        cache_key = f"auditlog:redacted-actor-label:{key}"
        cache.set(cache_key, "STALE LABEL", timeout=None)

        redact_actor(actor=self.alice)

        self.assertIsNone(cache.get(cache_key))
        self.assertEqual(get_redacted_actor_label(key), f"withdrawn ({key[:8]})")

    def test_user_url_hides_clue_without_permission(self):
        redact_actor(actor=self.alice)
        self.entry.refresh_from_db()
        request = RequestFactory().get("/admin/auditlog/logentry/")
        request.user = make_user("staff", "staff@example.com")
        model_admin = LogEntryAdmin(LogEntry, AdminSite())
        model_admin.request = request

        self.assertEqual(model_admin.user_url(self.entry), "redacted")

    def test_user_url_shows_clue_with_permission(self):
        key, _ = redact_actor(actor=self.alice)
        self.entry.refresh_from_db()
        investigator = make_user("investigator", "investigator@example.com")
        permission = get_clue_permission()
        investigator.user_permissions.add(permission)
        investigator = User.objects.get(pk=investigator.pk)
        request = RequestFactory().get("/admin/auditlog/logentry/")
        request.user = investigator
        model_admin = LogEntryAdmin(LogEntry, AdminSite())
        model_admin.request = request

        html = model_admin.user_url(self.entry)

        self.assertIn(f"actor_redaction_key={key}", html)
        self.assertIn(key[:8], html)

    def test_redaction_filter_requires_permission(self):
        key, _ = redact_actor(actor=self.alice)
        model_admin = LogEntryAdmin(LogEntry, AdminSite())

        def filtered(user):
            request = RequestFactory().get("/admin/auditlog/logentry/")
            request.user = user
            list_filter = ActorRedactionKeyFilter(
                request,
                {"actor_redaction_key": [key]},
                LogEntry,
                model_admin,
            )
            return list_filter.queryset(request, LogEntry.objects.all())

        outsider = make_user("outsider", "outsider@example.com")
        self.assertEqual(filtered(outsider).count(), 0)

        investigator = make_user("investigator", "investigator@example.com")
        investigator.user_permissions.add(
            get_clue_permission()
        )
        investigator = User.objects.get(pk=investigator.pk)
        self.assertEqual(filtered(investigator).count(), 1)


class RedactActorCommandTest(TestCase):
    def test_command_redacts_and_is_idempotent(self):
        alice = make_user("alice.one", "alice.one@example.com")
        make_entry(alice)
        out = StringIO()

        call_command("auditlogredactactor", user_id=alice.pk, yes=True, stdout=out)
        self.assertIn("Redacted 1 log entries.", out.getvalue())

        call_command("auditlogredactactor", user_id=alice.pk, yes=True, stdout=out)
        self.assertIn("Redacted 0 log entries.", out.getvalue())

    def test_command_redacts_deleted_account_by_email_clue(self):
        ghost = make_user("ghost", "ghost@example.com")
        entry = make_entry(ghost)
        ghost_pk, ghost_email = ghost.pk, ghost.email
        ghost.delete()
        out = StringIO()

        call_command(
            "auditlogredactactor",
            user_id=ghost_pk,
            email=ghost_email,
            yes=True,
            stdout=out,
        )

        self.assertIn("Redacted 1 log entries.", out.getvalue())
        entry.refresh_from_db()
        self.assertEqual(
            entry.actor_redaction_key,
            compute_redaction_key(ghost_pk, ghost_email),
        )
