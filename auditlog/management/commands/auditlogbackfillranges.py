from django.core.management.base import BaseCommand

from auditlog.ranges import backfill_range_projections


class Command(BaseCommand):
    help = "Backfill explicit coarse range projections for existing audit log entries."

    def handle(self, *args, **options):
        updated_count = backfill_range_projections()
        self.stdout.write(
            self.style.SUCCESS(
                f"Backfilled range projections for {updated_count} log entries."
            )
        )
