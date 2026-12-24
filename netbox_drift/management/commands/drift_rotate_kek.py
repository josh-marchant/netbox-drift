"""Re-wrap every locally stored data key under the current KEK without touching the encrypted secrets."""
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from netbox_drift.choices import SecretBackendChoices
from netbox_drift.models import Credential
from netbox_drift.secrets import EncryptionError, VaultError, rewrap_credential
from netbox_drift.secrets.backends import get_backend


class Command(BaseCommand):
    help = ("Re-wrap credential data keys under the current key-encryption key. Configure the new KEK first in "
            "DRIFT_KEK as '<new>=<key>,<old>=<key>' (current first), run this command, then remove the old key.")

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true", help="Report what would be re-wrapped.")
        parser.add_argument("--backend", choices=[SecretBackendChoices.LOCAL, SecretBackendChoices.AZURE_KEYWRAP],
                            help="Only this backend (default: all stored backends).")

    def handle(self, *args, **options):
        backends = [options["backend"]] if options["backend"] else list(SecretBackendChoices.STORED)
        rewrapped = skipped = 0
        targets = {}
        try:
            with transaction.atomic():
                for credential in Credential.objects.filter(backend__in=backends).exclude(ciphertext=""):
                    if credential.backend not in targets:
                        targets[credential.backend] = get_backend(credential.backend).kek_version()
                    target = targets[credential.backend]
                    if credential.kek_version == target:
                        skipped += 1
                        continue
                    old = credential.kek_version
                    if not options["dry_run"]:
                        rewrap_credential(credential, target)
                        # Bypass change logging: only key material moves, and it is never logged.
                        Credential.objects.filter(pk=credential.pk).update(wrapped_key=credential.wrapped_key,
                                                                           kek_version=credential.kek_version)
                    rewrapped += 1
                    self.stdout.write(f"{credential.name}: {old} -> {target}")
                if options["dry_run"]:
                    transaction.set_rollback(True)
        except (EncryptionError, VaultError) as exc:
            raise CommandError(f"Rotation aborted, nothing changed: {exc}")
        verb = "Would re-wrap" if options["dry_run"] else "Re-wrapped"
        self.stdout.write(self.style.SUCCESS(f"{verb} {rewrapped} credential(s); {skipped} already current."))
