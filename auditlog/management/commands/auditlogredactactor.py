from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from auditlog.redaction import redact_actor


class Command(BaseCommand):
    help = (
        "Withdraw directly displayable actor identifiers from log entries and "
        "stamp them with a redaction clue so they can still be correlated "
        "through the restricted entry point. Re-running is idempotent."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "-u",
            "--user-id",
            default=None,
            type=int,
            help="Primary key of the actor to redact.",
            dest="user_id",
        )
        parser.add_argument(
            "-e",
            "--email",
            default=None,
            help=(
                "Email of the actor to redact. Required to catch entries of "
                "deleted accounts where only the stored email remains."
            ),
            dest="email",
        )
        parser.add_argument(
            "-b",
            "--batch-size",
            default=1000,
            type=int,
            help="Number of entries updated per batch.",
            dest="batch_size",
        )
        parser.add_argument(
            "-y",
            "--yes",
            action="store_true",
            default=None,
            help="Continue without asking confirmation.",
            dest="yes",
        )

    def handle(self, *args, **options):
        user_id = options["user_id"]
        email = options["email"]
        batch_size = options["batch_size"]

        if user_id is None and not email:
            raise CommandError("Provide --user-id and/or --email.")

        actor = None
        if user_id is not None:
            actor = get_user_model().objects.filter(pk=user_id).first()
            if actor is not None and email is None:
                email = actor.email
            elif actor is None and not email:
                raise CommandError(
                    f"No account with id {user_id} exists. For deleted accounts, "
                    "also pass the approved --email clue."
                )

        answer = options["yes"]
        if answer is None:
            self.stdout.write(
                f"This will withdraw actor identifiers for user id {user_id} / "
                f"email {email} from all log entries."
            )
            response = (
                input("Are you sure you want to continue? [y/N]: ").lower().strip()
            )
            answer = response == "y"

        if not answer:
            self.stdout.write("Aborted.")
            return

        key, redacted = redact_actor(
            actor=actor, actor_pk=user_id, actor_email=email, batch_size=batch_size
        )
        self.stdout.write(
            f"Redacted {redacted} log entries. Redaction clue: {key}"
        )
