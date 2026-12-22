from django.core.management.base import BaseCommand

from netbox_drift.secrets.crypto import generate_kek


class Command(BaseCommand):
    help = "Print a new random AES-256 key-encryption key for DRIFT_KEK (store it outside the database)."

    def add_arguments(self, parser):
        parser.add_argument("--version", default="1", help="Version label to prefix (default 1).")

    def handle(self, *args, **options):
        self.stdout.write(f"{options['version']}={generate_kek()}")
