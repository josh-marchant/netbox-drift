from django.core.management.base import BaseCommand

from netbox_drift.engine.catalogue import sync_builtin_checks


class Command(BaseCommand):
    help = "Create or refresh built-in checks and compliance rules."

    def handle(self, *args, **options):
        sync_builtin_checks()
        self.stdout.write(self.style.SUCCESS("Built-in drift data is up to date."))
