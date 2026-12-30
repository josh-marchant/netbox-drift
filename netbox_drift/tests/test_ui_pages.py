"""Faults found by clicking through every page (development/ui-testing-2026-12-30.md)."""
import re
from importlib import import_module
from types import SimpleNamespace
from unittest import mock

from django.contrib.contenttypes.models import ContentType
from django.core.management import call_command
from django.db import connection
from django.test import override_settings
from django.urls import include, path, reverse

from core.models import ObjectChange, ObjectType
from utilities.testing import TestCase

from .. import tables
from ..alerts import dispatch
from ..models import AlertRecipient, AlertRule, ComplianceRule, Snapshot
from .test_alerts import deviation
from .utils import Fixtures, drift_settings, make_source

PAGE = "plugins:netbox_drift"


@drift_settings()
@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class PageTests(TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.email = "me@example.invalid"
        self.user.save()
        self.client.force_login(self.user)

    def page(self, name, *args, query=""):
        response = self.client.get(reverse(f"{PAGE}:{name}", args=args) + query)
        self.assertEqual(response.status_code, 200)
        return response

    def test_ssh_sessions_sort_by_snapshot(self):
        self.page("sshsession_list", query="?sort=snapshot")

    def test_row_menu_column_is_not_sortable(self):
        """NetBox saves the sort for the user, so a sort that fails keeps the page broken."""
        found = [t for t in vars(tables).values() if isinstance(t, type) and t.__module__ == tables.__name__
                 and "actions" in getattr(t, "base_columns", ()) and t._meta.model]
        self.assertGreater(len(found), 15)
        for table in found:
            self.assertFalse(table([]).columns["actions"].orderable, table.__name__)
        self.page("deviation_list", query="?view=rows&sort=actions")

    def test_recipient_without_a_type(self):
        rule = AlertRule.objects.create(name="Digest")
        response = self.client.post(reverse(f"{PAGE}:alertrecipient_add"), {"rule": rule.pk})
        self.assertEqual(response.status_code, 200)
        self.assertIn("type", response.context["form"].errors)
        self.assertFalse(AlertRecipient.objects.exists())

    def test_compliance_rule_without_a_library_rule(self):
        response = self.client.post(reverse(f"{PAGE}:compliancerule_add"), {
            "name": "Rack position", "condition_type": "library", "severity": "low",
            "object_type": ComplianceRule.objects.first().object_type_id})
        self.assertEqual(response.context["form"].errors["rule"], ["Choose a rule from the library."])

    def test_deviation_search_submits_on_enter(self):
        """NetBox's selects add text inputs, and a browser needs a submit button to submit a form with several."""
        html = self.page("deviation_list").content.decode()
        form = re.search(r'<form[^>]*id="drift-filter-form".*?</form>', html, re.S).group()
        form = re.sub(r"<noscript>.*?</noscript>", "", form, flags=re.S)
        self.assertIn('type="submit"', form)

    def test_menu_addresses_do_not_contain_each_other(self):
        """NetBox highlights each menu link whose address the current address starts with."""
        from ..navigation import menu

        urls = [reverse(item.link) for group in menu.groups for item in group.items]
        clashes = [(a, b) for a in urls for b in urls if a != b and b.startswith(a)]
        self.assertEqual(clashes, [])

    def test_old_addresses_still_work(self):
        for old, name in (("/plugins/drift/", "overview"), ("/plugins/drift/settings/email/", "emailsettings")):
            self.assertRedirects(self.client.get(old), reverse(f"{PAGE}:{name}"))

    def test_settings_tables_are_labelled(self):
        form_html = self.page("settings").content.decode()
        for name in ("truth_primary_virtual_machines", "driver_0", "driver_platform_0", "driver_pattern_0", "role_0",
                     "role_regex_0"):
            tag = re.search(rf'<(?:select|input)[^>]*name="{name}"[^>]*>', form_html).group()
            self.assertIn("aria-label=", tag, name)

    def test_snapshot_page_is_readable(self):
        snapshot = Snapshot.objects.create(
            data_source=make_source(), status="completed", scope={"complete": True, "devices": ["DC1-CORE-01"]},
            warnings=[{"message": "One address skipped."}])
        html = self.page("snapshot", snapshot.pk).content.decode()
        self.assertNotIn("<code></code>", html)
        self.assertNotIn("&#x27;devices&#x27;", html)
        self.assertIn("DC1-CORE-01", html)

    def test_digest_test_counts_every_deviation(self):
        fixtures = Fixtures()
        rule = AlertRule.objects.create(name="Digest", mode="digest", min_severity="info")
        for index in range(501):
            deviation(fixtures, f"port-{index:03}")
        with mock.patch.object(dispatch, "digest_context", wraps=dispatch.digest_context) as context:
            dispatch.send_rule_test(rule, self.user)
        self.assertEqual(len(context.call_args.args[1]), 501)

    def test_api_schema_can_be_generated(self):
        """NetBox makes up a description from the view's queryset when there is no docstring, and fails without one."""
        from drf_spectacular.generators import SchemaGenerator

        patterns = [path("api/plugins/drift/", include("netbox_drift.api.urls"))]
        schema = SchemaGenerator(patterns=patterns).get_schema(request=None, public=True)
        self.assertIn("/api/plugins/drift/ingest/snapshots/{id}/commit/", schema["paths"])


class RemovedModelTests(TestCase):
    def test_upgrade_removes_onboarding_change_log(self):
        """NetBox's upgrade runs remove_stale_contenttypes, which change log entries for a removed model block."""
        stale = ObjectType.objects.create(app_label="netbox_drift", model="onboarding", public=False, features=[])
        kept = ContentType.objects.get_for_model(Snapshot)
        for content_type in (stale, kept):
            ObjectChange.objects.create(user_name="admin", request_id="00000000-0000-0000-0000-000000000001",
                                        action="create", changed_object_type=content_type, changed_object_id=1,
                                        object_repr="DC1-CORE-01")
        from django.apps import apps

        migration = import_module("netbox_drift.migrations.0029_onboarding_change_log")
        migration.forwards(apps, SimpleNamespace(connection=connection))
        call_command("remove_stale_contenttypes", interactive=False, verbosity=0)
        self.assertFalse(ContentType.objects.filter(pk=stale.pk).exists())
        self.assertEqual(ObjectChange.objects.filter(changed_object_type=kept).count(), 1)
