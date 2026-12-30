"""UI views: every list/detail page renders with data, actions work, secrets are never rendered."""
import datetime
from unittest import mock

from django.core import mail
from django.core.exceptions import ValidationError
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from dcim.models import Device
from extras.models import ConfigTemplate
from utilities.testing import TestCase

from ..choices import CredentialTypeChoices
from ..models import (
    AlertRecipient, AlertRule, Credential, CredentialAssignment, DataSource, Deviation, NotificationLog, Observation,
    RemediationRun, SiteMapping, Snapshot, Suppression,
)
from ..secrets import store_secrets
from ..widgets import DriftTrendWidget, NewestDeviationsWidget, OpenDeviationsWidget, SourceHealthWidget
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source


def form_data(form, **overrides):
    """POST data a browser would send for an unchanged form, with overrides."""
    data = {}
    for name, field in form.fields.items():
        value = form[name].value()
        if value in (None, "", []):
            continue
        if isinstance(value, bool):
            if value:
                data[name] = "on"
            continue
        data[name] = [str(getattr(v, "pk", v)) for v in value] if isinstance(value, (list, tuple)) else             str(getattr(value, "pk", value))
    data.update(overrides)
    return {k: v for k, v in data.items() if v is not None}


@drift_settings()
@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend", EXEMPT_VIEW_PERMISSIONS=["*"])
class ViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.email = "me@example.invalid"
        self.user.save()
        self.client.force_login(self.user)
        self.source = make_source()
        template = ConfigTemplate.objects.create(name="t", template_code="hostname {{ device.name }}\n")
        Device.objects.filter(pk=self.fx.sw1.pk).update(config_template=template)

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000
            obs.append({"type": "config", "parent": "d0", "key": {"kind": "running"},
                        "data": {"text": "hostname wrong\n"}})

        self.s1 = ingest_and_process(self.source, device_envelope(
            self.fx, key="v1", mutate=mutate, object_types=["device", "interface", "ip_address", "vlan", "config"]))
        def mutate2(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000  # keeps the deviation open
            obs[3]["data"]["mtu"] = 1600  # sw1 ethernet1/1/3 changes between the two snapshots

        self.s2 = ingest_and_process(self.source, device_envelope(self.fx, key="v2", mutate=mutate2))
        self.mtu = Deviation.objects.get(field="mtu", netbox_object_id=self.fx.iface(self.fx.sw1, "ethernet1/1/2").pk)
        self.config = Deviation.objects.get(kind="config")

    def get(self, url, status=200):
        response = self.client.get(url)
        self.assertEqual(response.status_code, status, (url, response.content[:500]))
        return response

    def test_all_detail_and_list_pages(self):
        credential = Credential(name="cred", type="ssh_password", username="u")
        store_secrets(credential, {"password": "do-not-render-me"})
        credential.save()
        assignment = CredentialAssignment.objects.create(credential=credential, scope=self.fx.site)
        mapping = SiteMapping.objects.create(data_source=self.source, external_id="N_1", site=self.fx.site)
        suppression = Suppression.objects.create(name="s", reason="r", field="mtu")
        rule = AlertRule.objects.create(name="r")
        recipient = AlertRecipient.objects.create(rule=rule, type="email", email="x@example.invalid")
        log = NotificationLog.objects.create(recipient="x@example.invalid", mode="digest", status="sent", subject="s")
        run = RemediationRun.objects.create(user=self.user, status="completed", results={})
        objects = [self.source, mapping, credential, assignment, self.s1, Observation.objects.first(),
                   self.mtu.check_definition, self.mtu, suppression, rule, recipient, log, run]
        for obj in objects:
            self.get(obj.get_absolute_url())
            name = obj._meta.model_name
            self.get(reverse(f"plugins:netbox_drift:{name}_list"))
            self.get(reverse(f"plugins:netbox_drift:{name}_changelog", args=[obj.pk]))
        self.assertNotContains(self.get(rule.get_absolute_url()), "may reach nobody")
        lonely = AlertRule.objects.create(name="lonely")
        self.assertContains(self.get(lonely.get_absolute_url()), "This rule has no recipients")
        skipped = NotificationLog.objects.create(rule=lonely, recipient="nobody", mode="digest", status="skipped",
                                                 subject="Digest skipped", error="Nothing new")
        page = self.get(skipped.get_absolute_url())
        self.assertContains(page, "Reason")
        self.assertNotContains(page, reverse("plugins:netbox_drift:notificationlog_retry", args=[skipped.pk]))
        page = self.get(credential.get_absolute_url())
        self.assertNotContains(page, "do-not-render-me")
        edit = self.get(reverse("plugins:netbox_drift:credential_edit", args=[credential.pk]))
        self.assertNotContains(edit, "do-not-render-me")
        self.assertContains(edit, "Currently set")
        for name in ("overview", "settings", "emailsettings"):
            self.get(reverse(f"plugins:netbox_drift:{name}"))
        from ..models import ComplianceRule

        self.get(ComplianceRule.objects.first().get_absolute_url())

    def test_object_tabs_show_badges(self):
        response = self.get(reverse("dcim:device_drift", args=[self.fx.sw1.pk]))
        self.assertContains(response, self.mtu.name)
        self.get(reverse("dcim:interface_drift", args=[self.mtu.netbox_object_id]))
        self.get(reverse("dcim:site_drift", args=[self.fx.site.pk]) + "?all=1")
        detail = self.get(self.fx.sw1.get_absolute_url())
        self.assertContains(detail, "Drift")

    def test_suppression_pages_say_what_is_silenced(self):
        from ..engine.lifecycle import refresh_suppressions

        check = self.mtu.check_definition
        suppression = Suppression.objects.create(name="lab mtu", reason="Lab switches run jumbo frames",
                                                 check_definition=check, field="mtu", site=self.fx.site,
                                                 expires_at=timezone.now() + datetime.timedelta(days=3))
        refresh_suppressions()
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, "suppressed")
        summary = f"MTU from the {check} check at {self.fx.site}"
        self.assertEqual(suppression.summary, summary)
        self.assertEqual(suppression.status, ("Expires in 2 days", "orange"))
        self.assertIn(self.mtu, suppression.matching())
        self.assertEqual({d.pk for d in suppression.matching()},
                         {d.pk for d in Deviation.objects.all() if suppression.criteria_match(d)})

        listing = self.get(reverse("plugins:netbox_drift:suppression_list"))
        self.assertContains(listing, summary)
        self.assertContains(listing, f"?suppression_id={suppression.pk}&amp;status=suppressed")
        detail = self.get(suppression.get_absolute_url())
        silenced = suppression.deviations.filter(status="suppressed").count()
        self.assertGreaterEqual(silenced, 1)
        self.assertContains(detail, f"Silencing now ({silenced})")
        self.assertContains(detail, "A deviation must match every row above.")
        self.assertNotContains(detail, "Key regex")  # unset criteria are left out
        filtered = self.get(reverse("plugins:netbox_drift:deviation_list") +
                            f"?view=rows&suppression_id={suppression.pk}&status=suppressed")
        self.assertContains(filtered, self.mtu.name)

        # The deviation says what silences it, with a way to turn that off.
        page = self.get(self.mtu.get_absolute_url())
        self.assertContains(page, "Silenced by suppression")
        self.assertContains(page, "Lab switches run jumbo frames")
        change = reverse("plugins:netbox_drift:suppression_change", args=[suppression.pk, "disable"])
        self.assertContains(page, change)

        from django.db import connection

        connection.run_on_commit.clear()  # TestCase never commits the create above
        with self.captureOnCommitCallbacks(execute=True):
            self.client.post(change, {"return_url": self.mtu.get_absolute_url()})
        suppression.refresh_from_db()
        self.mtu.refresh_from_db()
        self.assertEqual((suppression.enabled, suppression.status[0], self.mtu.status), (False, "Off", "open"))
        self.client.post(reverse("plugins:netbox_drift:suppression_change", args=[suppression.pk, "extend"]))
        suppression.refresh_from_db()
        self.assertGreater(suppression.expires_at, timezone.now() + datetime.timedelta(days=32))
        self.assertContains(self.get(suppression.get_absolute_url()), "Not silencing anything: it is off.")

    def test_suppression_form_previews_what_it_silences(self):
        check = self.mtu.check_definition
        add = self.get(reverse("plugins:netbox_drift:suppression_add"))
        self.assertContains(add, "What to silence")
        self.assertContains(add, reverse("plugins:netbox_drift:suppression_preview"))
        form = add.context["form"]
        self.assertGreater(form.initial["expires_at"], timezone.now() + datetime.timedelta(days=29))
        self.assertNotIn("rule:", str(form.fields["field"].choices))  # compliance rules have their own picker

        preview = reverse("plugins:netbox_drift:suppression_preview")
        self.assertContains(self.get(preview + "?enabled=on"), "Fill in at least one field")
        page = self.get(preview + f"?enabled=on&check_definition={check.pk}&field=mtu")
        open_mtu = Deviation.objects.filter(check_definition=check, field="mtu", status__in=("open", "acknowledged"))
        would = open_mtu.count()
        self.assertGreaterEqual(would, 1)
        self.assertContains(page, f"Would silence <strong>{would}</strong> open deviation")
        self.assertContains(page, f"MTU from the {check} check")
        self.assertContains(page, self.mtu.name)
        self.assertContains(page, f"check_id={check.pk}")  # "Show them on Deviations"
        self.assertContains(self.get(preview + f"?check_definition={check.pk}"), "turned off, so it silences nothing")
        self.assertContains(self.get(preview + "?enabled=on&key_regex=%28"), "a valid regular expression")
        nothing = self.get(preview + f"?enabled=on&check_definition={check.pk}&field=mtu&key_regex=no-such-port")
        self.assertContains(nothing, "Would silence <strong>0</strong> open deviations at the moment")

        # Saved from the form: the preview of the saved suppression counts what it silences now.
        response = self.client.post(reverse("plugins:netbox_drift:suppression_add"), {
            "name": "mtu", "reason": "known", "enabled": "on", "check_definition": check.pk, "field": "mtu"})
        self.assertEqual(response.status_code, 302)
        from ..engine.lifecycle import refresh_suppressions

        refresh_suppressions()
        saved = Suppression.objects.get(name="mtu")
        page = self.get(preview + f"?enabled=on&check_definition={check.pk}&field=mtu&suppression_pk={saved.pk}")
        self.assertContains(page, f"Silencing <strong>{would}</strong> now")

    def test_suppress_options_say_what_they_cover(self):
        check = self.mtu.check_definition
        page = self.get(reverse("plugins:netbox_drift:deviation_suppress", args=[self.mtu.pk]))
        self.assertContains(page, f"Only this: MTU from the {check} check on {self.mtu.netbox_object} (1 deviation)")
        at_site = Deviation.objects.filter(check_definition=check, field="mtu", site=self.fx.site,
                                           status__in=("open", "acknowledged", "suppressed")).count()
        self.assertContains(page, f"MTU from the {check} check at {self.fx.site} ({at_site} deviation")
        self.assertContains(page, "drift-suppress-names")  # the name follows the chosen option
        self.assertEqual(page.context["form"].initial["name"],
                         f"MTU from the {check} check on {self.mtu.netbox_object}")
        keys = [key for key, _ in page.context["form"].fields["match"].choices]
        self.assertEqual(keys[:3], ["object", "problem_site", "problem"])
        if len(check.fields or []) <= 1:
            self.assertNotIn("check", keys)  # same as the problem

    def test_deviation_actions(self):
        url = reverse("plugins:netbox_drift:deviation_action", args=[self.mtu.pk, "acknowledge"])
        self.get(url)
        self.client.post(url, {"note": "looking", "assigned_to": self.user.pk})
        self.mtu.refresh_from_db()
        self.assertEqual((self.mtu.status, self.mtu.assigned_to), ("acknowledged", self.user))
        self.client.post(reverse("plugins:netbox_drift:deviation_action", args=[self.mtu.pk, "comment"]),
                         {"note": "a comment"})
        self.assertTrue(self.mtu.events.filter(event="comment", note="a comment").exists())
        self.client.post(reverse("plugins:netbox_drift:deviation_action", args=[self.mtu.pk, "dismiss"]),
                         {"note": "lab"})
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, "dismissed")
        self.client.post(reverse("plugins:netbox_drift:deviation_action", args=[self.mtu.pk, "reopen"]))
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, "open")
        self.get(reverse("plugins:netbox_drift:deviation_suppress", args=[self.mtu.pk]))
        self.client.post(reverse("plugins:netbox_drift:deviation_suppress", args=[self.mtu.pk]),
                         {"name": "quiet", "match": "object", "reason": "known"})
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, "suppressed")

    def test_bulk_actions(self):
        url = reverse("plugins:netbox_drift:deviation_bulk_action", args=["acknowledge"])
        confirm = self.client.post(url, {"pk": [self.mtu.pk, self.config.pk]})
        self.assertEqual(confirm.status_code, 200)
        self.assertContains(confirm, "Acknowledge 2 deviations")
        self.client.post(url, {"pk": [self.mtu.pk, self.config.pk], "_confirm": "1"})
        self.assertEqual(set(Deviation.objects.filter(pk__in=[self.mtu.pk, self.config.pk])
                             .values_list("status", flat=True)), {"acknowledged"})
        dismiss = reverse("plugins:netbox_drift:deviation_bulk_action", args=["dismiss"])
        self.client.post(dismiss, {"pk": [self.mtu.pk], "_confirm": "1"})  # no reason: refused
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, "acknowledged")
        # One deviation is one kind of problem: one suppression for the problem, not one per row.
        suppress = reverse("plugins:netbox_drift:deviation_bulk_suppress")
        page = self.client.post(suppress, {"pk": [self.mtu.pk]})
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, f"MTU from the {self.mtu.check_definition} check (")
        self.client.post(suppress, {"pk": [self.mtu.pk], "_confirm": "1", "name": "bulk", "match": "problem",
                                    "reason": "bulk"})
        suppression = Suppression.objects.get(name="bulk")
        self.assertEqual((suppression.check_definition, suppression.field), (self.mtu.check_definition, "mtu"))
        rows = self.get(reverse("plugins:netbox_drift:deviation_list") + "?view=rows&state=all&kind=mismatch")
        self.assertContains(rows, "Review fixes")

    def test_group_actions_work_on_the_whole_issue(self):
        from ..views.deviation_groups import issue_groups

        mtu_open = Deviation.objects.filter(check_definition=self.mtu.check_definition, field="mtu",
                                            status__in=("open", "acknowledged", "stale"))
        expected = set(mtu_open.values_list("pk", flat=True))
        self.assertGreater(len(expected), 1)
        query = f"check_id={self.mtu.check_definition_id}&field=mtu&state=open"
        # Review fixes for the whole issue.
        review = self.client.post(reverse("plugins:netbox_drift:deviation_review") + f"?{query}", {"_all": "1"})
        self.assertEqual(review.status_code, 200)
        self.assertEqual({d.pk for d in review.context["deviations"]}, expected)
        # Acknowledge all: the confirm page lists exactly the issue's deviations.
        url = reverse("plugins:netbox_drift:deviation_bulk_action", args=["acknowledge"]) + f"?{query}"
        confirm = self.client.post(url, {"_all": "1"})
        self.assertEqual(confirm.context["count"], len(expected))
        self.client.post(url.split("?")[0], {"pk": list(expected), "_confirm": "1"})
        self.assertEqual(set(mtu_open.values_list("status", flat=True)), {"acknowledged"})
        # Suppress this problem: a single suppression silences all of them.
        suppress = reverse("plugins:netbox_drift:deviation_bulk_suppress") + f"?{query}"
        page = self.client.post(suppress, {"_all": "1"})
        self.assertEqual(page.context["count"], len(expected))
        self.client.post(suppress.split("?")[0], {"pk": list(expected), "_confirm": "1", "name": "mtu lab",
                                                  "match": "problem", "reason": "lab MTU"})
        self.assertEqual(Suppression.objects.filter(name__startswith="mtu lab").count(), 1)
        self.assertEqual(set(Deviation.objects.filter(pk__in=expected).values_list("status", flat=True)),
                         {"suppressed"})
        self.assertFalse([g for g in issue_groups(Deviation.objects.filter(status__in=("open",)))
                          if g["filters"].get("field") == "mtu"])

    def test_issues_view_is_the_default(self):
        url = reverse("plugins:netbox_drift:deviation_list")
        page = self.get(url)
        self.assertTemplateUsed(page, "netbox_drift/deviation_groups.html")
        self.assertEqual(page.context["view"], "issues")
        groups = {(g["filters"].get("check_id"), g["filters"].get("field")): g for g in page.context["groups"]}
        mtu = groups[(self.mtu.check_definition_id, "mtu")]
        open_mtu = Deviation.objects.filter(check_definition=self.mtu.check_definition, field="mtu",
                                            status__in=("open", "acknowledged", "stale"))
        self.assertEqual(mtu["count"], open_mtu.count())
        self.assertEqual(mtu["fixable"], sum(1 for d in open_mtu if d.can_apply))
        self.assertEqual(mtu["name"], "Interface settings differ · MTU")
        self.assertIn("view=rows", mtu["rows_url"])
        self.assertContains(page, "kinds of problem")
        self.assertContains(page, f"Review {mtu['fixable']} fix")
        self.assertEqual([v["key"] for v in page.context["quick"]["views"] if v["selected"]], ["issues"])
        self.assertNotContains(page, "/delete/")
        summary = page.context["summary"]
        self.assertEqual(summary["count"], Deviation.objects.filter(status__in=("open", "acknowledged",
                                                                                 "stale")).count())
        # The rows link narrows to the issue and says so.
        rows = self.get(url + mtu["rows_url"])
        self.assertEqual({r.record.pk for r in rows.context["table"].page.object_list}, set(open_mtu.values_list(
            "pk", flat=True)))
        self.assertContains(rows, "Showing: Interface settings differ · MTU")
        # By device; not remembered: the next plain visit is back on Issues.
        devices = self.get(url + "?view=devices")
        sw1 = next(g for g in devices.context["groups"] if g["object"] == self.fx.sw1)
        sw1_open = Deviation.objects.filter(device=self.fx.sw1, status__in=("open", "acknowledged", "stale"))
        self.assertEqual(sw1["count"], sw1_open.count())
        # Kinds of problem are counted like the Issues view: check (or rule) and field.
        self.assertEqual(sw1["issues"], len(set(sw1_open.values_list("check_definition", "compliance_rule", "field"))))
        self.assertEqual(self.get(url).context["view"], "issues")
        # Links to one deviation, exports and table refreshes always get the table.
        self.assertTemplateUsed(self.get(url + f"?id={self.mtu.pk}"), "netbox_drift/deviation_list.html")

    def test_filter_bar(self):
        url = reverse("plugins:netbox_drift:deviation_list")
        page = self.get(url + f"?view=rows&site_id={self.fx.site.pk}&kind=mismatch&state=attention")
        quick = page.context["quick"]
        states = {s["key"]: s for s in quick["states"]}
        open_ = Deviation.objects.filter(status__in=("open", "stale"), site=self.fx.site, kind="mismatch")
        self.assertEqual(states["attention"]["count"], open_.count())
        self.assertTrue(states["attention"]["selected"])
        # Other views and states keep the filters.
        views = {v["key"]: v for v in quick["views"]}
        self.assertIn(f"site_id={self.fx.site.pk}", views["issues"]["url"])
        self.assertIn("kind=mismatch", states["all"]["url"])
        self.assertEqual(quick["values"]["kind"], "mismatch")
        self.assertContains(page, f'<option value="{self.fx.sw1.pk}"')
        self.assertFalse(quick["show_informational"])  # no info-only deviations here: no control for them
        has_fix = self.get(url + "?view=rows&has_fix=true")
        self.assertTrue(all(r.record.proposed_change for r in has_fix.context["table"].page.object_list))

    def test_long_messages_are_shown_in_full(self):
        """Regression: issue examples and table rows cut long messages (e.g. cabling reasons) with no way to read them."""
        long = "No cable; LLDP neighbour sw9 ethernet1/1/9 " + "x" * 200 + "; no fix: the end of the reason"
        Deviation.objects.filter(field="mtu").update(message=long, message_parts={})  # a row from before parts
        url = reverse("plugins:netbox_drift:deviation_list")
        issues = self.get(url + "?view=issues")
        self.assertContains(issues, "no fix: the end of the reason")
        self.assertNotContains(issues, "text-truncate")
        rows = self.get(url + "?view=rows&field=mtu")
        self.assertContains(rows, "no fix: the end of the reason")

    def test_rows_view(self):
        page = self.get(reverse("plugins:netbox_drift:deviation_list") + "?view=rows&state=all")
        html = page.content.decode()
        self.assertIn(f'<a href="{self.fx.sw1.get_absolute_url()}">{self.fx.sw1}</a>', html)  # Device / VM column
        self.assertIn(f'<a href="{self.mtu.get_absolute_url()}">{self.mtu.name}</a>', html)
        self.assertIn("Problem", html)
        # The problem is laid out from its parts: label, muted old value, new value.
        mtu_line = ('<span class="fw-medium">MTU:</span> <span class="text-secondary">1500</span> '
                    '<span class="text-secondary">→</span> 9000')
        self.assertIn(mtu_line, html)
        self.assertContains(self.get(self.mtu.get_absolute_url()), mtu_line)
        self.assertNotIn("/delete/", html)
        self.assertIn("Acknowledge", html)  # row menu and bulk buttons
        self.assertIn(reverse("plugins:netbox_drift:deviation_bulk_suppress"), html)

    def test_no_delete_or_edit_for_deviations(self):
        from django.urls import NoReverseMatch

        for name in ("deviation_delete", "deviation_bulk_delete", "deviation_edit"):
            with self.assertRaises(NoReverseMatch):
                reverse(f"plugins:netbox_drift:{name}", **({"args": [1]} if name != "deviation_bulk_delete" else {}))
        detail = self.get(self.mtu.get_absolute_url())
        self.assertNotContains(detail, f"/deviations/{self.mtu.pk}/delete/")
        self.assertNotContains(detail, f"/deviations/{self.mtu.pk}/edit/")

    def test_deviation_detail_page(self):
        detail = self.get(self.mtu.get_absolute_url())
        self.assertContains(detail, f"<title>{self.mtu.message}")
        for text in ("What's wrong", "About this check", "Review fix", "On the network", "Technical details"):
            self.assertContains(detail, text)
        same = detail.context["same_count"]
        self.assertEqual(same, Deviation.objects.filter(check_definition=self.mtu.check_definition, field="mtu",
                                                        status__in=("open", "acknowledged", "stale"))
                         .exclude(pk=self.mtu.pk).count())
        if same:
            self.assertContains(detail, "The same problem on")
        self.assertEqual(str(self.mtu).split("(")[-1], "MTU)")  # readable field name, not 'mtu'

    def test_row_fix_popup(self):
        from django.apps import apps

        from dcim.models import Interface

        list_page = self.get(reverse("plugins:netbox_drift:deviation_list") + "?view=rows")
        url = reverse("plugins:netbox_drift:deviation_quick_apply", args=[self.mtu.pk])
        self.assertContains(list_page, f'hx-get="{url}"')  # Fix button on the applicable row
        self.assertContains(list_page, 'id="htmx-modal"')
        self.assertContains(list_page, reverse("plugins:netbox_drift:deviation_configdiff", args=[self.config.pk]))
        modal = self.get(url)
        self.assertContains(modal, "9000")
        self.assertContains(modal, 'hx-post="' + url)
        self.get(reverse("plugins:netbox_drift:deviation_quick_apply", args=[self.config.pk]), status=403)
        data = {"target": "live"} if apps.is_installed("netbox_branching") else {}
        # Dry run: re-rendered in the modal, nothing written.
        response = self.client.post(url, {**data, "dry_run": "on"}, HTTP_HX_REQUEST="true")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Dry run")
        iface = Interface.objects.get(pk=self.mtu.netbox_object_id)
        self.assertEqual(iface.mtu, 1500)
        response = self.client.post(url, data, HTTP_HX_REQUEST="true")
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response["HX-Refresh"], "true")
        iface.refresh_from_db()
        self.assertEqual(iface.mtu, 9000)
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, "applied")

    def test_row_fix_popup_includes_other_fixes_on_the_object(self):
        from dcim.models import Interface

        e3 = self.fx.iface(self.fx.sw1, "ethernet1/1/3")

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/3")["data"].update(mode="tagged", untagged_vlan=10,
                                                                        tagged_vlans=[20])

        ingest_and_process(self.source, device_envelope(self.fx, key="trunk", mutate=mutate))
        untagged = Deviation.objects.get(field="untagged_vlan", netbox_object_id=e3.pk)
        others = Deviation.objects.filter(netbox_object_id=e3.pk, field__in=("mode", "tagged_vlans"))
        url = reverse("plugins:netbox_drift:deviation_quick_apply", args=[untagged.pk])
        modal = self.get(url)
        for other in others:
            self.assertContains(modal, f'name="include" value="{other.pk}" checked')
        self.assertNotContains(modal, 'id="drift-fix-all"')  # one other fix: its own box is already one click
        # Fields as NetBox names them, never data keys.
        for text in ("Untagged VLAN", "Tagged VLANs", "802.1Q mode"):
            self.assertContains(modal, text)
        for raw in ("· untagged_vlan", "· tagged_vlans", "Tagged vlans", "Untagged vlan"):
            self.assertNotContains(modal, raw)
        from django.apps import apps

        data = {"target": "live"} if apps.is_installed("netbox_branching") else {}
        response = self.client.post(url, {**data, "include": [o.pk for o in others]}, HTTP_HX_REQUEST="true")
        self.assertEqual(response.status_code, 204, response.content[:500])
        e3 = Interface.objects.get(pk=e3.pk)
        self.assertEqual((e3.mode, e3.untagged_vlan, list(e3.tagged_vlans.all())),
                         ("tagged", self.fx.vlan10, [self.fx.vlan20]))
        self.assertEqual(set(Deviation.objects.filter(netbox_object_id=e3.pk, field__in=(
            "mode", "untagged_vlan", "tagged_vlans")).values_list("status", flat=True)), {"applied"})

    def test_each_change_is_shown_once(self):
        """Three open fixes on a port all setting the 802.1Q mode: the popup and the review page show it once."""
        import re

        from django.contrib.contenttypes.models import ContentType

        from ..engine import proposals
        from ..models import CheckDefinition

        e3 = self.fx.iface(self.fx.sw1, "ethernet1/1/3")

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/3")["data"].update(mode="tagged", untagged_vlan=10,
                                                                        tagged_vlans=[20])

        ingest_and_process(self.source, device_envelope(self.fx, key="trunk-once", mutate=mutate))
        untagged = Deviation.objects.get(field="untagged_vlan", netbox_object_id=e3.pk)
        tagged = Deviation.objects.get(field="tagged_vlans", netbox_object_id=e3.pk)
        # A separate mode deviation from before such fixes were folded together (as on existing installs).
        mode = Deviation.objects.create(
            kind="mismatch", status="open", object_type="interface", key_str=f"nb|dcim.interface|{e3.pk}",
            field="mode", name=e3.name, message="802.1Q mode: not set → tagged", device=self.fx.sw1,
            check_definition=CheckDefinition.objects.get(slug="interface-fields"),
            netbox_object_type=ContentType.objects.get_for_model(e3), netbox_object_id=e3.pk,
            fingerprint="m" * 64, field_diffs={"mode": {"label": "802.1Q mode", "observed": "tagged"}},
            proposed_change=proposals.update(e3, {"mode": "tagged"}, f"{e3}: 802.1Q mode → tagged"))
        modal = self.get(reverse("plugins:netbox_drift:deviation_quick_apply", args=[tagged.pk])).content.decode()
        self.assertEqual(modal.count(">802.1Q mode</td>"), 1, modal)
        line = re.search(r'data-fixes="([\d ]+)">\s*<td class="text-nowrap">802\.1Q mode</td>', modal)
        self.assertEqual(set(map(int, line.group(1).split())), {untagged.pk, tagged.pk, mode.pk})
        self.assertEqual(modal.count(">Untagged VLAN</td>"), 1)
        self.assertNotIn("ethernet1/1/3 · ", modal)  # fixes are named by what they change, not the port again
        self.assertNotIn("conflict", modal)
        # Two other fixes: one box ticks or unticks them all (no name: it isn't submitted).
        self.assertIn('<input type="checkbox" class="form-check-input" id="drift-fix-all">', modal)
        self.assertIn("All other fixes", modal)
        # The review page: one row for the port, each change once.
        review = self.client.post(reverse("plugins:netbox_drift:deviation_review"),
                                  {"pk": [untagged.pk, tagged.pk, mode.pk]}).content.decode()
        self.assertEqual(review.count("802.1Q mode:"), 1)
        self.assertIn("3 fixes:", review)
        # The heading counts each fix once by what it's for, not every field it writes.
        self.assertIn("(1 × 802.1Q mode, 1 × tagged VLANs, 1 × untagged VLAN)", review)
        # Different values for one field are flagged before anything is applied.
        mode.proposed_change = proposals.update(e3, {"mode": "access"}, f"{e3}: 802.1Q mode → access")
        mode.save()
        modal = self.get(reverse("plugins:netbox_drift:deviation_quick_apply", args=[tagged.pk])).content.decode()
        self.assertIn("conflict", modal)
        self.assertIn("These fixes want different values", modal)

    def test_row_fix_hidden_without_permission(self):
        self.user.is_superuser = False
        self.user.save()
        self.add_permissions("netbox_drift.view_deviation")
        list_page = self.get(reverse("plugins:netbox_drift:deviation_list") + "?view=rows")
        self.assertNotContains(list_page, "deviation_quick_apply")
        self.assertNotContains(list_page, reverse("plugins:netbox_drift:deviation_quick_apply", args=[self.mtu.pk]))
        self.get(reverse("plugins:netbox_drift:deviation_quick_apply", args=[self.mtu.pk]), status=403)

    def test_list_shows_open_issues_by_default(self):
        from ..choices import DeviationStatusChoices as S

        url = reverse("plugins:netbox_drift:deviation_list") + "?view=rows"
        Deviation.objects.filter(pk=self.mtu.pk).update(status=S.APPLIED)
        Deviation.objects.filter(pk=self.config.pk).update(status=S.RESOLVED)
        default = self.get(url)
        shown = {r.record.pk for r in default.context["table"].page.object_list}
        self.assertNotIn(self.mtu.pk, shown)
        self.assertNotIn(self.config.pk, shown)
        self.assertEqual(default.context["table"].rows.data.data.count(),
                         Deviation.objects.filter(status__in=S.UNHANDLED).count())
        states = {s["key"]: s for s in default.context["quick"]["states"]}
        self.assertTrue(states["attention"]["selected"])
        base = reverse("plugins:netbox_drift:deviation_list")
        fixed = self.get(base + states["fixed"]["url"])
        self.assertEqual({r.record.pk for r in fixed.context["table"].page.object_list}, {self.mtu.pk, self.config.pk})
        self.assertTrue(fixed.context["table"].columns["status"].visible)  # mixed statuses: the column shows
        everything = self.get(base + states["all"]["url"])
        self.assertEqual(everything.context["table"].rows.data.data.count(), Deviation.objects.count())
        # An explicit status filter is honoured as given.
        applied = self.get(url + "&status=applied")
        self.assertEqual({r.record.pk for r in applied.context["table"].page.object_list}, {self.mtu.pk})

    def test_acknowledged_status_assignee_and_note(self):
        from ..choices import DeviationStatusChoices as S
        from ..views.deviations import apply_action

        base = reverse("plugins:netbox_drift:deviation_list")
        rows = base + "?view=rows"
        long_note = "Waiting on change CHG-1234. " + "x" * 2000
        apply_action(self.mtu, "acknowledge", self.user, long_note, assigned_to=self.user)
        # A system note written later (no user) isn't the one shown.
        self.mtu.log_event("suppressed", note="Matched suppression 'later'.")

        # Default: needs attention only, so the acknowledged one is left out.
        default = self.get(rows)
        shown = {d.pk for d in default.context["table"].rows.data.data}
        self.assertNotIn(self.mtu.pk, shown)
        self.assertEqual(len(shown), Deviation.objects.filter(status__in=S.UNHANDLED).count())
        states = {s["key"]: s for s in default.context["quick"]["states"]}
        self.assertEqual(states["acknowledged"]["count"], 1)

        acknowledged = self.get(base + states["acknowledged"]["url"] + "&view=rows")
        self.assertEqual({d.pk for d in acknowledged.context["table"].rows.data.data}, {self.mtu.pk})
        table = acknowledged.context["table"]
        for column in ("status", "assigned_to", "note"):
            self.assertTrue(table.columns[column].visible, column)
        self.assertContains(acknowledged, "mdi-note-text-outline")
        self.assertContains(acknowledged, "Waiting on change CHG-1234.")
        self.assertNotContains(acknowledged, "x" * 400)  # shortened in the hover
        self.assertNotContains(acknowledged, "Matched suppression")

        # The old Open link still lists both, and lights both buttons.
        both = self.get(rows + "&state=open")
        self.assertIn(self.mtu.pk, {d.pk for d in both.context["table"].rows.data.data})
        lit = {s["key"] for s in both.context["quick"]["states"] if s["selected"]}
        self.assertEqual(lit, {"attention", "acknowledged"})

        # Grouped views say how many are acknowledged and who has them.
        for view in ("issues", "devices"):
            page = self.get(base + f"?view={view}&state=all")
            self.assertContains(page, "1 acknowledged")
            self.assertContains(page, f'assigned to <span class="text-body">{self.user.username}</span>')

        # The deviation page shows the note in full.
        detail = self.get(self.mtu.get_absolute_url())
        self.assertContains(detail, "Latest note")
        self.assertContains(detail, "x" * 900)  # notes are stored up to 1,000 characters

    def test_config_and_snapshot_diffs(self):
        response = self.get(reverse("plugins:netbox_drift:deviation_configdiff", args=[self.config.pk]))
        self.assertContains(response, "hostname wrong")
        self.assertContains(response, "Remediation snippet")
        diff = self.get(reverse("plugins:netbox_drift:snapshot_diff") + f"?a={self.s1.pk}&b={self.s2.pk}")
        self.assertContains(diff, "mtu")
        self.get(reverse("plugins:netbox_drift:snapshot_diff") + f"?a={self.s1.pk}&b={self.s2.pk}"
                 f"&device={self.fx.sw1.pk}")

    def test_data_source_token_shown_once_and_operations(self):
        external = DataSource.objects.create(name="ext", type="external")
        self.client.post(reverse("plugins:netbox_drift:datasource_token", args=[external.pk]))
        first = self.get(external.get_absolute_url())
        self.assertContains(first, "drift_")
        second = self.get(external.get_absolute_url())
        self.assertNotContains(second, "copy it now")
        builtin = DataSource.objects.create(name="devices", type="devices", targets_filter={"site": ["nowhere"]})
        with mock.patch("netbox_drift.jobs.CollectJob.enqueue_for") as enqueue:
            enqueue.return_value = mock.Mock(pk=1)
            self.client.post(reverse("plugins:netbox_drift:datasource_run", args=[builtin.pk]))
            enqueue.assert_called_once()
        response = self.client.post(reverse("plugins:netbox_drift:datasource_test", args=[builtin.pk]), follow=True)
        self.assertContains(response, "Test connection")
        with mock.patch("netbox_drift.ingestion.loader.queue_processing") as queue:
            self.client.post(reverse("plugins:netbox_drift:snapshot_reprocess", args=[self.s1.pk]))
            queue.assert_called_once()

    def test_settings_and_tests(self):
        response = self.client.post(reverse("plugins:netbox_drift:emailsettings"),
                                    {"mode": "netbox", "port": 587, "security": "starttls", "timeout": 30,
                                     "from_address": "drift@example.invalid", "from_name": "Drift"})
        self.assertEqual(response.status_code, 302)
        self.client.post(reverse("plugins:netbox_drift:emailsettings_test"))
        self.assertEqual(len(mail.outbox), 1)
        response = self.client.post(reverse("plugins:netbox_drift:settings"),
                                    form_data(self.get(reverse("plugins:netbox_drift:settings")).context["form"],
                                              owned_all=["description", "mtu"]))
        self.assertEqual(response.status_code, 302, response.content[-3000:])
        rule = AlertRule.objects.create(name="rule", mode="immediate")
        self.client.post(reverse("plugins:netbox_drift:alertrule_test", args=[rule.pk]))
        self.assertEqual(len(mail.outbox), 2)

    def test_alert_rule_form_layout_and_recipients(self):
        from tenancy.models import Contact, ContactRole
        from users.models import Group, User

        add = reverse("plugins:netbox_drift:alertrule_add")
        page = self.get(add)
        # Mode-specific fields carry show/hide rules; template overrides are not on the form.
        self.assertContains(page, 'data-show-when="mode=immediate"')
        self.assertContains(page, 'data-show-when="schedule=cron"')
        self.assertContains(page, 'data-show-when="triggers=escalation"')
        self.assertNotIn("html_template", page.context["form"].fields)
        self.assertNotIn("data-show-when", str(page.context["form"]["item_cap"]))  # digests use it too
        # Validation: an immediate rule needs a trigger; an enabled rule needs a recipient; inactive users are
        # refused; a half-set quiet hours window only matters for immediate rules.
        retired = User.objects.create(username="retired", email="retired@example.invalid", is_active=False)
        base = form_data(page.context["form"], name="checks", mode="immediate")
        base.pop("triggers", None)
        form = self.client.post(add, {**base, "recipient_users": [str(retired.pk)]}).context["form"]
        self.assertEqual(form.errors["triggers"], ["Select at least one trigger."])
        self.assertEqual(form.errors["recipient_users"], ["Inactive NetBox user: retired."])
        form = self.client.post(add, {**base, "triggers": ["new"]}).context["form"]
        self.assertEqual(form.errors["recipient_users"], ["Add at least one recipient, or untick Enabled."])
        form = self.client.post(add, {**base, "triggers": ["new"], "recipient_emails": "a@example.invalid",
                                      "quiet_hours_start": "22:00"}).context["form"]
        self.assertIn("Set both ends", str(form.errors["quiet_hours_end"]))
        response = self.client.post(add, {**base, "mode": "digest", "recipient_emails": "a@example.invalid",
                                          "quiet_hours_start": "22:00", "escalation_hours": ""})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(AlertRule.objects.get(name="checks").escalation_hours, 24)
        AlertRule.objects.filter(name="checks").delete()
        alice = User.objects.create(username="alice", email="alice@example.invalid")
        nomail = User.objects.create(username="nomail")
        group = Group.objects.create(name="netops")
        role = ContactRole.objects.create(name="Owner", slug="owner")
        contact = Contact.objects.create(name="Desk", email="desk@example.invalid")
        data = form_data(page.context["form"], name="core", mode="immediate", triggers=["new"],
                         recipient_users=[str(alice.pk), str(nomail.pk)], recipient_groups=[str(group.pk)],
                         recipient_contact_roles=[str(role.pk)], recipient_emails="NOC@example.invalid\nops@example.invalid")
        response = self.client.post(add, data)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "NetBox user with no email address: nomail.")
        self.assertFalse(AlertRule.objects.filter(name="core").exists())
        data["recipient_users"] = [str(alice.pk)]
        response = self.client.post(add, data)
        self.assertEqual(response.status_code, 302, response.content[-2000:])
        rule = AlertRule.objects.get(name="core")
        self.assertEqual(sorted(str(r) for r in rule.recipients.all()), [
            "Contact role on affected object: Owner", "Email address: noc@example.invalid",
            "Email address: ops@example.invalid", "NetBox group: netops", "NetBox user: alice"])
        # Stored template wording survives an edit; recipients are pre-filled and synced.
        AlertRule.objects.filter(pk=rule.pk).update(subject_template="[{{ rule.name }}]")
        kept = set(rule.recipients.exclude(type="group").values_list("pk", flat=True))
        edit = reverse("plugins:netbox_drift:alertrule_edit", args=[rule.pk])
        form = self.get(edit).context["form"]
        self.assertEqual(form["recipient_emails"].value(), "noc@example.invalid\nops@example.invalid")
        data = form_data(form, recipient_groups=[], recipient_contacts=[str(contact.pk)])
        data.pop("recipient_groups")
        response = self.client.post(edit, data)
        self.assertEqual(response.status_code, 302, response.content[-2000:])
        rule.refresh_from_db()
        self.assertEqual(rule.subject_template, "[{{ rule.name }}]")
        self.assertFalse(rule.recipients.filter(type="group").exists())
        self.assertTrue(rule.recipients.filter(type="contact", contact=contact).exists())
        self.assertTrue(kept <= set(rule.recipients.values_list("pk", flat=True)))

    def test_choice_lists_render_as_tick_boxes(self):
        """Regression: NetBox's input.html adds class="form-control" to Django's checkbox/radio options."""
        import re

        from ..models import CheckDefinition

        pages = [reverse("plugins:netbox_drift:settings"), reverse("plugins:netbox_drift:alertrule_add"),
                 reverse("plugins:netbox_drift:checkdefinition_edit",
                         args=[CheckDefinition.objects.get(slug="interface-fields").pk]),
                 reverse("plugins:netbox_drift:deviation_suppress", args=[self.mtu.pk]),
                 reverse("plugins:netbox_drift:suppression_add"),
                 reverse("plugins:netbox_drift:deviation_review") + f"?pk={self.mtu.pk}",
                 reverse("plugins:netbox_drift:datasource_add")]
        # The vCenter "Statuses Drift leaves alone" list and the DNS/scan status lists are on the data source page.
        source_page = self.get(pages[-1]).content.decode()
        for name in ("vcenter_status_preserve", "azure_status_preserve", "azure_size_units", "prefix_statuses",
                     "dns_ip_statuses"):
            self.assertIn(f'name="{name}"', source_page)
        for url in pages:
            html = self.get(url).content.decode()
            inputs = re.findall(r'<input[^>]*type="(?:checkbox|radio)"[^>]*>', html)
            self.assertTrue(inputs, url)
            broken = [i for i in inputs if "form-control" in i]
            self.assertEqual(broken, [], url)
        settings = self.get(pages[0]).content.decode()
        self.assertRegex(settings, r'<input type="checkbox" name="missing_excluded_statuses" value="planned" '
                                   r'class="form-check-input"[^>]* checked')

    def test_condensed_menu_and_section_tabs(self):
        """Site mappings, relation rules and identities are data source tabs; assignments a tab of Credentials."""
        from django.contrib.contenttypes.models import ContentType

        from ..models import ObjectIdentity, RelationRule
        from ..navigation import menu

        links = [i.link for group in menu.groups for i in group.items]
        self.assertIn("plugins:netbox_drift:credential_list", links)
        for gone in ("sitemapping_list", "relationrule_list", "objectidentity_list", "credentialassignment_list"):
            self.assertNotIn(f"plugins:netbox_drift:{gone}", links)

        # Credentials and Assignments share a tab bar, with the current page active.
        for name, active in (("credential_list", "Credentials"), ("credentialassignment_list", "Assignments")):
            html = self.get(reverse(f"plugins:netbox_drift:{name}")).content.decode()
            self.assertIn('class="nav nav-pills nav-sm mt-2 drift-section-tabs"', html)
            self.assertRegex(html, rf'nav-link py-1 active"\s+aria-current="page"\s+href="[^"]+">'
                                   rf'<i class="mdi [^"]+"></i>{active}</a>')

        vcenter = make_source(name="vc", type="vcenter")
        other = make_source(name="other feed")
        SiteMapping.objects.create(data_source=vcenter, external_id="domain-c1", external_name="Cluster A")
        SiteMapping.objects.create(data_source=other, external_id="N_9", external_name="Elsewhere")
        RelationRule.objects.create(data_source=vcenter, match_on="vm_name", pattern="^web-", field="site",
                                    site=self.fx.site)
        ObjectIdentity.objects.create(object_type=ContentType.objects.get_for_model(Device), object_id=self.fx.sw1.pk,
                                      data_source=vcenter, external_id="uuid-sw1")

        def tab(name, source):
            return reverse(f"plugins:netbox_drift:datasource_{name}", kwargs={"pk": source.pk})

        page = self.get(vcenter.get_absolute_url()).content.decode()
        for name in ("sitemappings", "relationrules", "identities"):
            self.assertIn(f'href="{tab(name, vcenter)}"', page)
        self.assertIn("1 site from this source has no NetBox site yet", page)
        mappings = self.get(tab("sitemappings", vcenter)).content.decode()
        self.assertIn("Cluster A", mappings)
        self.assertNotIn("Elsewhere", mappings)
        add = reverse("plugins:netbox_drift:sitemapping_add")
        self.assertIn(f'href="{add}?data_source={vcenter.pk}&amp;return_url={tab("sitemappings", vcenter)}"', mappings)
        self.assertContains(self.get(tab("relationrules", vcenter)), "^web-")
        self.assertContains(self.get(tab("identities", vcenter)), "uuid-sw1")

        # A push source with no rules or identities doesn't get those tabs.
        page = self.get(other.get_absolute_url()).content.decode()
        self.assertIn(f'href="{tab("sitemappings", other)}"', page)  # it has a mapping
        self.assertNotIn(f'href="{tab("relationrules", other)}"', page)
        self.assertNotIn(f'href="{tab("identities", other)}"', page)

    def test_ssh_session_pages_and_settings(self):
        import datetime

        from django.utils import timezone

        from ..constants import clear_settings_cache, plugin_setting
        from ..models import DriftSettings, SSHCommand, SSHSession

        self.addCleanup(clear_settings_cache)
        session = SSHSession.objects.create(data_source=self.source, in_snapshot=self.s2, device=self.fx.sw1,
                                            device_name=self.fx.sw1.name, host="10.0.0.1", driver="netmiko:dell_os10",
                                            started=timezone.now() - datetime.timedelta(seconds=3),
                                            finished=timezone.now(), command_count=1)
        SSHCommand.objects.create(session=session, sequence=1, command="show version", output="OS10 10.5.4",
                                  started=timezone.now())
        page = self.get(session.get_absolute_url())
        self.assertContains(page, "show version")
        self.assertContains(page, "OS10 10.5.4")
        listing = self.get(reverse("plugins:netbox_drift:sshsession_list") + f"?device_id={self.fx.sw1.pk}")
        self.assertContains(listing, "10.0.0.1")
        self.get(reverse("plugins:netbox_drift:sshsession_changelog", args=[session.pk]))
        self.assertContains(self.get(self.s2.get_absolute_url()), "SSH sessions")
        self.assertContains(self.get(reverse("dcim:device_drift", args=[self.fx.sw1.pk])), "SSH sessions")
        api = self.client.get(reverse("plugins-api:netbox_drift-api:sshsession-detail", args=[session.pk]))
        self.assertEqual(api.json()["commands"][0]["output"], "OS10 10.5.4")
        api_list = self.client.get(reverse("plugins-api:netbox_drift-api:sshsession-list"))
        self.assertIsNone(api_list.json()["results"][0]["commands"])  # outputs only on the detail endpoint

        # Settings: shown with the defaults (off, 7 days); saving the defaults stores "use default".
        url = reverse("plugins:netbox_drift:settings")
        form = self.get(url).context["form"]
        self.assertFalse(form["ssh_log_enabled"].value())
        self.assertEqual(form["ssh_log_retention_days"].value(), 7)
        data = form_data(form, ssh_log_enabled="on", ssh_log_retention_days="14")
        self.assertEqual(self.client.post(url, data).status_code, 302)
        clear_settings_cache()
        self.assertEqual((plugin_setting("ssh_log_enabled"), plugin_setting("ssh_log_retention_days")), (True, 14))
        data = form_data(self.get(url).context["form"], ssh_log_enabled=None, ssh_log_retention_days="7")
        self.assertEqual(self.client.post(url, data).status_code, 302)
        settings = DriftSettings.load()
        self.assertEqual((settings.ssh_log_enabled, settings.ssh_log_retention_days), (None, None))
        # Keep resolved deviations for: default 90, stored only when changed.
        form = self.get(url).context["form"]
        self.assertEqual(form["deviation_retention_days"].value(), 90)
        self.assertEqual(self.client.post(url, form_data(form, deviation_retention_days="30")).status_code, 302)
        clear_settings_cache()
        self.assertEqual(plugin_setting("deviation_retention_days"), 30)
        self.assertEqual(DriftSettings.load().deviation_retention_days, 30)

    def test_cable_type_input_and_settings(self):
        from types import SimpleNamespace

        from ..constants import clear_settings_cache, plugin_setting
        from ..engine.cabling import type_labels
        from ..engine.proposals import required_input
        from ..forms.actions import ApplyForm
        from ..models import DriftSettings

        self.addCleanup(clear_settings_cache)
        labels = type_labels()

        def form_for(**spec):
            proposal = {"action": "connect", "required_inputs": [
                required_input("type", None, "Cable type", choices=list(labels), choice_labels=labels, **spec)]}
            return ApplyForm(deviations=[SimpleNamespace(pk=7, proposed_change=proposal)])

        detected = form_for(default="dac-passive", help_text="From the module: SFP28 25GBASE-CR-5.0M.")
        field = detected.fields["7__type"]
        self.assertEqual(field.initial, "dac-passive")
        self.assertEqual(dict(field.choices)["smf-os2"], labels["smf-os2"])  # NetBox's labels, not "Smf-Os2"
        self.assertNotIn("Best guess", field.help_text)
        guessed = form_for(suggested="cat6", help_text="Best guess from the port types.").fields["7__type"]
        self.assertEqual(guessed.initial, "cat6")
        self.assertIn("Best guess, please check it", guessed.help_text)
        unknown = form_for(help_text="Neither end reported its module.").fields["7__type"]
        self.assertIsNone(unknown.initial)
        self.assertEqual(unknown.choices[0][0], "")  # must be chosen

        # Drift settings: house standards for copper / multimode / single-mode.
        url = reverse("plugins:netbox_drift:settings")
        form = self.get(url).context["form"]
        self.assertEqual((form["cable_copper_type"].value(), form["cable_multimode_type"].value(),
                          form["cable_singlemode_type"].value()), ("cat6", "mmf-om4", "smf-os2"))
        self.assertNotIn("smf-os2", dict(form.fields["cable_copper_type"].choices))
        data = form_data(form, cable_copper_type="cat6a", cable_multimode_type="mmf-om3")
        self.assertEqual(self.client.post(url, data).status_code, 302)
        clear_settings_cache()
        self.assertEqual((plugin_setting("cable_copper_type"), plugin_setting("cable_multimode_type")),
                         ("cat6a", "mmf-om3"))
        settings = DriftSettings.load()
        self.assertIsNone(settings.cable_singlemode_type)  # unchanged default stored as "use default"

    def test_drift_settings_page(self):
        from dcim.models import DeviceRole, Platform

        from ..constants import clear_settings_cache, plugin_setting
        from ..models import DriftSettings

        url = reverse("plugins:netbox_drift:settings")
        platform = Platform.objects.create(name="Dell OS10 lab", slug="lab-os10")
        role = DeviceRole.objects.create(name="Core switch", slug="core-switch")
        page = self.get(url)
        form = page.context["form"]
        body = page.content.decode()
        body = body[body.index('<form method="post">'):body.index("</form>", body.index('<form method="post">'))]
        self.assertNotIn('{"', body)  # no JSON anywhere in the form
        self.assertNotIn("[&quot;", body)
        self.assertEqual(form["missing_grace_snapshots"].value(), plugin_setting("missing_grace_snapshots"))
        # Saving unchanged keeps following configuration.py.
        response = self.client.post(url, form_data(form))
        self.assertEqual(response.status_code, 302, getattr(response, "context", None) and
                         response.context["form"].errors.as_json())
        saved = DriftSettings.load()
        self.assertIsNone(saved.bulk_apply_limit)
        self.assertIsNone(saved.driver_map)
        self.assertIsNone(saved.missing_excluded_statuses)
        self.assertIsNone(saved.ignored_vm_name_patterns)
        self.assertIsNone(saved.report_lower_speed)
        self.assertEqual(form["ignored_vm_name_patterns"].value(), r"^\[DECOM\]")  # one per line
        # Real changes are stored and take effect.
        data = form_data(form, bulk_apply_limit="50", missing_excluded_statuses=["planned"],
                         owned_all=["description"], **{"owned__dcim__interface": ["mtu"]},
                         role_regex_0="^core-", role_0="core-switch", report_lower_speed="on",
                         ignored_vm_name_patterns="^\\[DECOM\\]\n-old$",
                         driver_platform_0=str(platform.pk), driver_0="netmiko:dell_os10")
        for key in [k for k in data if k.startswith(("driver_pattern_", "driver_platform_", "driver_"))
                    and not k.endswith("_0")]:
            data.pop(key)
        data.pop("driver_pattern_0", None)
        response = self.client.post(url, data)
        self.assertEqual(response.status_code, 302, response.content[-2000:])
        saved = DriftSettings.load()
        clear_settings_cache()
        self.assertEqual(plugin_setting("bulk_apply_limit"), 50)
        self.assertEqual(plugin_setting("missing_excluded_statuses"), ["planned"])
        self.assertIs(plugin_setting("report_lower_speed"), True)
        self.assertEqual(plugin_setting("ignored_vm_name_patterns"), [r"^\[DECOM\]", "-old$"])
        self.assertEqual(saved.netbox_owned_fields, {"*": ["description"], "dcim.interface": ["mtu"]})
        self.assertEqual(saved.role_patterns, [{"regex": "^core-", "role": "core-switch"}])
        self.assertEqual(plugin_setting("driver_map"), {r"^lab\-os10$": "netmiko:dell_os10"})
        self.assertEqual(saved.owned_fields_for("dcim.interface"), {"description", "mtu"})
        # Bad input is explained, nothing saved.
        bad_vm = self.client.post(url, {**data, "ignored_vm_name_patterns": "^[DECOM"})
        self.assertEqual(bad_vm.status_code, 200)
        self.assertContains(bad_vm, "invalid pattern")
        bad = self.client.post(url, {**data, "role_regex_1": "(unclosed", "role_1": "core-switch",
                                     "hostname_regex": "[", "bulk_apply_limit": "51"})
        self.assertEqual(bad.status_code, 200)
        self.assertContains(bad, "invalid pattern")
        clear_settings_cache()
        self.assertEqual(plugin_setting("bulk_apply_limit"), 50)
        DriftSettings.objects.all().delete()
        clear_settings_cache()
        _ = role

    def test_credential_connection_options(self):
        add = reverse("plugins:netbox_drift:credential_add")
        page = self.get(add)
        self.assertContains(page, 'data-show-when="type=snmp_v3"')
        response = self.client.post(add, {"name": "snmp3", "type": "snmp_v3", "username": "mon", "backend": "local",
                                          "option_port": 1161, "snmp_auth_protocol": "sha256",
                                          "snmp_priv_protocol": "aes256"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        credential = Credential.objects.get(name="snmp3")
        self.assertEqual(credential.options, {"port": 1161, "auth_protocol": "sha256", "priv_protocol": "aes256"})
        # Switching to SSH drops the SNMP-only options; unknown options are kept.
        Credential.objects.filter(pk=credential.pk).update(options={**credential.options, "legacy": True})
        edit = reverse("plugins:netbox_drift:credential_edit", args=[credential.pk])
        self.assertEqual(self.get(edit).context["form"]["snmp_auth_protocol"].value(), "sha256")
        response = self.client.post(edit, {"name": "snmp3", "type": "ssh_password", "username": "mon",
                                           "backend": "local", "snmp_auth_protocol": "sha256"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        credential.refresh_from_db()
        self.assertEqual(credential.options, {"legacy": True})

    def test_check_form_fields(self):
        from ..engine.check_admin import CLOSABLE
        from ..models import CheckDefinition

        check = CheckDefinition.objects.get(slug="interface-fields")
        edit = reverse("plugins:netbox_drift:checkdefinition_edit", args=[check.pk])
        page = self.get(edit)
        form = page.context["form"]
        self.assertIn("mtu", form["compared_fields"].value())
        for name in ("name", "slug", "description", "object_type", "kind", "tags", "ignore_lines"):
            self.assertNotIn(name, form.fields)  # catalogue-owned, or only for the config check
        self.assertContains(page, "skipped when NetBox has no value")  # how each field is compared
        # Unticking MTU would close the open MTU deviations: the first Save only says so.
        mtu_open = Deviation.objects.filter(check_definition=check, field="mtu", status__in=CLOSABLE)
        expected = mtu_open.count()
        self.assertGreater(expected, 0)
        data = form_data(form, compared_fields=[f for f in form["compared_fields"].value() if f != "mtu"],
                         scope_roles=[self.fx.role.pk], scope_statuses=["active"])
        first = self.client.post(edit, data)
        self.assertEqual(first.status_code, 200)
        self.assertTrue(first.context["form"].needs_confirmation)
        self.assertContains(first, f"Saving will close {expected} open deviation")
        self.assertContains(first, "on MTU, because it will no longer be compared")
        check.refresh_from_db()
        self.assertTrue(next(f for f in check.fields if f["field"] == "mtu").get("enabled", True))
        self.assertEqual(mtu_open.count(), expected)
        # Confirmed: saved, and only the MTU deviations are closed, with a note.
        response = self.client.post(edit, {**data, "confirm_closures": str(expected)})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        check.refresh_from_db()
        self.assertFalse(next(f for f in check.fields if f["field"] == "mtu")["enabled"])
        self.assertTrue(next(f for f in check.fields if f["field"] == "description")["enabled"])
        self.assertEqual(check.scope_filter, {"role_id": [self.fx.role.pk], "status": ["active"]})
        self.assertEqual(check.slug, "interface-fields")
        self.assertEqual(mtu_open.count(), 0)
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, "resolved")
        self.assertIn("MTU no longer compared", self.mtu.events.latest("created").note)

        config = CheckDefinition.objects.get(slug="config-compliance")
        edit = reverse("plugins:netbox_drift:checkdefinition_edit", args=[config.pk])
        page = self.get(edit)
        self.assertContains(page, "^ntp clock-period")  # built-in ignore lines shown, not editable
        form = page.context["form"]
        self.assertFalse(form["ignore_lines"].value())
        bad = self.client.post(edit, form_data(form, ignore_lines="^snmp-server engineID\n(unclosed"))
        self.assertIn("ignore_lines", bad.context["form"].errors)
        response = self.client.post(edit, form_data(form, ignore_lines="^snmp-server engineID\n^! Last change"))
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        config.refresh_from_db()
        self.assertEqual(config.parameters["ignore_regex"], ["^snmp-server engineID", "^! Last change"])
        self.assertIn("^ntp clock-period", config.ignore_patterns())

    def test_check_form_refuses_meaningless_settings(self):
        from dcim.models import Site

        from ..models import CheckDefinition

        check = CheckDefinition.objects.get(slug="interface-fields")
        edit = reverse("plugins:netbox_drift:checkdefinition_edit", args=[check.pk])
        form = self.get(edit).context["form"]
        none = self.client.post(edit, form_data(form, compared_fields=[]))
        self.assertIn("turn it off instead", str(none.context["form"].errors["compared_fields"]))
        empty = Site.objects.create(name="Empty", slug="empty")
        nothing = self.client.post(edit, form_data(form, scope_sites=[empty.pk]))
        self.assertIn("No device matches", str(nothing.context["form"].errors["scope_sites"]))
        unknown = self.client.post(edit, form_data(form, scope_extra="colour=blue"))
        self.assertIn("Not a NetBox filter here: colour", str(unknown.context["form"].errors["scope_extra"]))
        invalid = self.client.post(edit, form_data(form, scope_extra="status=nonsense"))
        self.assertIn("Invalid filter value", str(invalid.context["form"].errors["scope_extra"]))
        check.refresh_from_db()
        self.assertEqual(check.scope_filter, {})
        # A check about things not in NetBox yet can't be scoped: no scope fields, and the page says why.
        undocumented = CheckDefinition.objects.get(slug="device-undocumented")
        page = self.get(reverse("plugins:netbox_drift:checkdefinition_edit", args=[undocumented.pk]))
        self.assertFalse([n for n in page.context["form"].fields if n.startswith("scope_")])
        self.assertContains(page, "no NetBox device or VM to filter on")
        # VM checks don't offer a manufacturer filter.
        vm = CheckDefinition.objects.get(slug="vm-fields")
        vm_form = self.get(reverse("plugins:netbox_drift:checkdefinition_edit", args=[vm.pk])).context["form"]
        self.assertIn("scope_sites", vm_form.fields)
        self.assertNotIn("scope_manufacturers", vm_form.fields)

    def test_checks_list_switch_and_detail(self):
        from django.urls import NoReverseMatch

        from ..engine.check_admin import CLOSABLE
        from ..models import CheckDefinition

        check = CheckDefinition.objects.get(slug="interface-fields")
        closable = Deviation.objects.filter(check_definition=check, status__in=CLOSABLE).count()
        listing = self.get(reverse("plugins:netbox_drift:checkdefinition_list"))
        for text in ("Interfaces &amp; MACs", "Devices &amp; hardware", "How checks work", "Interface settings differ",
                     f"This closes its {closable} open deviation"):
            self.assertContains(listing, text)
        filtered = self.get(reverse("plugins:netbox_drift:checkdefinition_list") + "?q=MTU")
        self.assertContains(filtered, "Interface settings differ")
        self.assertNotContains(filtered, "Undocumented device")
        for name in ("checkdefinition_add", "checkdefinition_bulk_edit", "checkdefinition_bulk_delete",
                     "checkdefinition_bulk_import"):
            with self.assertRaises(NoReverseMatch):
                reverse(f"plugins:netbox_drift:{name}")
        self.get(reverse("plugins:netbox_drift:checkdefinition_delete", args=[check.pk]), status=404)

        detail = self.get(check.get_absolute_url())
        for text in ("What it finds", "How it's compared", "collectors rarely know", "Applies to"):
            self.assertContains(detail, text)
        self.assertNotContains(detail, f"/checks/{check.pk}/delete/")
        config = self.get(CheckDefinition.objects.get(slug="config-compliance").get_absolute_url())
        self.assertContains(config, "Always ignored")

        toggle = reverse("plugins:netbox_drift:checkdefinition_toggle", args=[check.pk])
        row = self.client.post(toggle, {}, HTTP_HX_REQUEST="true")
        self.assertEqual(row.status_code, 200)
        self.assertContains(row, f"Turned off and closed {closable} open deviation")
        check.refresh_from_db()
        self.assertFalse(check.enabled)
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, "resolved")
        self.assertIn("turned off", self.mtu.events.latest("created").note)
        self.client.post(toggle, {"enabled": "on"}, HTTP_HX_REQUEST="true")
        check.refresh_from_db()
        self.assertTrue(check.enabled)

        # A hand-made check never runs: it's listed as not used and can be deleted.
        mine = CheckDefinition.objects.create(name="Mine", slug="mine", object_type="device", kind="mismatch")
        self.assertContains(self.get(reverse("plugins:netbox_drift:checkdefinition_list")), "Not used")
        self.assertContains(self.get(mine.get_absolute_url()), "never finds anything")
        delete = reverse("plugins:netbox_drift:checkdefinition_delete", args=[mine.pk])
        self.assertEqual(self.client.post(delete, {"confirm": True}).status_code, 302)
        self.assertFalse(CheckDefinition.objects.filter(slug="mine").exists())

    def test_compliance_rule_form_fields(self):
        from core.models import ObjectType

        from ..models import ComplianceRule

        add = reverse("plugins:netbox_drift:compliancerule_add")
        page = self.get(add)
        self.assertContains(page, 'data-show-when="rule=prefix_utilisation"')
        prefix_type = ObjectType.objects.get(app_label="ipam", model="prefix")
        base = {"object_type": prefix_type.pk, "severity": "medium", "enabled": "on"}
        response = self.client.post(add, {**base, "name": "busy prefixes", "condition_type": "library",
                                          "rule": "prefix_utilisation", "threshold": 80,
                                          "filter": "https://netbox.example/ipam/prefixes/?status=active&page=2"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        rule = ComplianceRule.objects.get(name="busy prefixes")
        self.assertEqual(rule.parameters, {"threshold": 80, "exclude_containers": False})
        self.assertEqual(rule.filter, {"status": ["active"]})  # pasted URL: paging dropped
        edit = reverse("plugins:netbox_drift:compliancerule_edit", args=[rule.pk])
        form = self.get(edit).context["form"]
        self.assertEqual(form["threshold"].value(), 80)
        self.assertEqual(form["filter"].value(), "status=active")
        # A plain filter-set rule needs no library rule and clears library settings.
        response = self.client.post(edit, {**base, "name": "busy prefixes", "condition_type": "filter",
                                           "rule": "prefix_utilisation", "filter": "status=deprecated"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        rule.refresh_from_db()
        self.assertEqual((rule.rule, rule.parameters, rule.filter), ("", {}, {"status": ["deprecated"]}))
        # Library rule without a choice, and a bad pattern, are explained on their fields.
        bad = self.client.post(add, {**base, "name": "x", "condition_type": "library"})
        self.assertIn("rule", bad.context["form"].errors)
        bad = self.client.post(add, {**base, "name": "x", "condition_type": "library", "rule": "name_regex",
                                     "name_pattern": "(unclosed"})
        self.assertIn("name_pattern", bad.context["form"].errors)

    def test_vcenter_pick_lists(self):
        from ipam.models import Prefix

        from ..collectors.base import CollectorError
        from ..forms.fields import exact_pattern

        inventory = {"clusters": ["DC1/lab", "DC1/prod"], "folders": ["Servers", "Servers/Linux", "vm"],
                     "pools": ["Resources"], "portgroups": ["Backup", "Prod-Web"]}
        whole, part = Prefix.objects.create(prefix="10.1.0.0/16"), Prefix.objects.create(prefix="10.1.5.0/24")
        credential = Credential.objects.create(name="vc-account", type="vcenter", username="reader")
        vc = DataSource.objects.create(name="vc", type="vcenter", credential=credential, parameters={
            "host": "vc.example.invalid", "cluster_exclude": ["^DC1/lab$", "^tmp"],
            "folder_include": [exact_pattern("Servers", True), exact_pattern("Gone", True)],
            "vm_interface_exclude": ["^Backup$"], "verify_ssl": True,
            "permitted_subnets": ["10.1.0.0/16", "!10.1.5.0/24", "192.0.2.0/24"], "future_option": 5})
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[vc.pk])
        with mock.patch("netbox_drift.collectors.vcenter.list_inventory", return_value=inventory) as read:
            form = self.get(edit).context["form"]
        read.assert_called_once_with("vc.example.invalid", credential, 443, True)
        # Stored patterns split into names picked from the lists and hand-written patterns.
        self.assertEqual(form["vcenter_cluster_exclude_pick"].value(), ["DC1/lab"])
        self.assertEqual(form["vcenter_cluster_exclude"].value(), "^tmp")
        self.assertEqual(form["vcenter_folder_include_pick"].value(), ["Servers", "Gone"])
        self.assertIn(("Gone", "Gone (not found in vCenter)"), form.fields["vcenter_folder_include_pick"].choices)
        self.assertIn(("Prod-Web", "Prod-Web"), form.fields["vcenter_vm_interface_exclude_pick"].choices)
        self.assertEqual(form["vcenter_subnets_only"].value(), [whole.pk])
        self.assertEqual(form["vcenter_subnets_except"].value(), [part.pk])
        self.assertEqual(form["vcenter_permitted_subnets"].value(), "192.0.2.0/24")
        self.assertIn("2 clusters, 3 VM folders, 1 resource pool, 2 port groups",
                      form.fields["vcenter_host"].help_text)
        self.assertFalse(form.fields["vcenter_folder_include_pick"].disabled)
        # Patterns collapse behind a toggle; the lists are there, so nothing asks for them to start open.
        attrs = form.fields["vcenter_cluster_exclude"].widget.attrs
        self.assertIn("data-advanced", attrs)
        self.assertNotIn("data-advanced-open", attrs)
        self.assertNotIn("data-advanced", form.fields["vcenter_vm_exclude"].widget.attrs)  # VM names: patterns only
        # Concurrency only applies to network devices; the two tag fields say which is which.
        self.assertEqual(form.fields["concurrency"].widget.attrs["data-show-when"], "type=devices|idrac")
        self.assertEqual(form.fields["scope_tags"].label, "Device tags")

        # Saving: picks become anchored patterns beside the advanced ones; networks and unknown settings kept.
        data = form_data(form, vcenter_folder_include_pick=["Servers/Linux"],
                         vcenter_vm_interface_exclude_pick=["Backup", "Prod-Web"],
                         vcenter_pool_exclude_pick=["Resources"])
        with mock.patch("netbox_drift.collectors.vcenter.list_inventory", return_value=inventory):
            response = self.client.post(edit, data)
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        vc.refresh_from_db()
        self.assertEqual({k: vc.parameters.get(k) for k in (
            "cluster_exclude", "folder_include", "pool_exclude", "vm_interface_exclude", "permitted_subnets",
            "future_option")}, {
            "cluster_exclude": ["^DC1/lab$", "^tmp"], "folder_include": ["^Servers/Linux(/|$)"],
            "pool_exclude": ["^Resources(/|$)"], "vm_interface_exclude": ["^Backup$", exact_pattern("Prod-Web")],
            "permitted_subnets": ["10.1.0.0/16", "!10.1.5.0/24", "192.0.2.0/24"], "future_option": 5})
        # The source page shows the settings by name, grouped like the form, not as raw JSON.
        page = self.get(vc.get_absolute_url())
        self.assertContains(page, "vCenter settings")
        self.assertContains(page, '<span class="badge text-bg-secondary">Servers/Linux</span>', html=True)
        self.assertContains(page, '<code title="Pattern">^tmp</code>', html=True)
        self.assertContains(page, '<span class="badge text-bg-secondary">10.1.5.0/24</span>', html=True)
        self.assertContains(page, "future_option")
        self.assertNotContains(page, "^Servers/Linux(/|$)")

        # vCenter unreachable: the lists are disabled and keep what's picked; the patterns still save.
        failure = CollectorError("Could not read the vCenter inventory: TimeoutError")
        with mock.patch("netbox_drift.collectors.vcenter.list_inventory", side_effect=failure):
            form = self.get(edit).context["form"]
            self.assertTrue(form.fields["vcenter_folder_include_pick"].disabled)
            self.assertIn("TimeoutError", form.fields["vcenter_host"].help_text)
            self.assertIn("Available once vCenter can be read", form.fields["vcenter_cluster_include_pick"].help_text)
            self.assertIn("data-advanced-open", form.fields["vcenter_cluster_include"].widget.attrs)  # shown open
            response = self.client.post(edit, form_data(form, vcenter_cluster_exclude="^tmp\n^old-",
                                                        vcenter_folder_include_pick=[]))
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        vc.refresh_from_db()
        self.assertEqual(vc.parameters["cluster_exclude"], ["^DC1/lab$", "^tmp", "^old-"])
        self.assertEqual(vc.parameters["folder_include"], ["^Servers/Linux(/|$)"])

        # No address or credential yet: no vCenter call, and the address field says what's needed.
        with mock.patch("netbox_drift.collectors.vcenter.list_inventory") as read:
            form = self.get(reverse("plugins:netbox_drift:datasource_add") + "?type=vcenter").context["form"]
        read.assert_not_called()
        self.assertIn("choose its account", form.fields["vcenter_host"].help_text)
        self.assertTrue(form.fields["vcenter_cluster_include_pick"].disabled)

    def test_data_source_help_is_per_type(self):
        """Fields several types share explain themselves for each type separately, not "X does this, Y does that"."""
        import re

        page = self.get(reverse("plugins:netbox_drift:datasource_add"))
        form = page.context["form"]

        def parts(name):
            return dict(re.findall(r'<span data-help-when="([^"]+)">(.*?)</span>', form.fields[name].help_text))

        concurrency = parts("concurrency")
        self.assertIn("SSH", concurrency["type=devices"])
        self.assertNotIn("Redfish", concurrency["type=devices"])
        self.assertIn("Redfish", concurrency["type=idrac"])
        self.assertNotIn("SSH", concurrency["type=idrac"])
        credential = parts("credential")
        self.assertNotIn("Meraki", credential["type=vcenter"])
        self.assertNotIn("vCenter", credential["type=meraki"])
        self.assertEqual(set(parts("timeout")), {"type=devices", "type=idrac", "type=vcenter", "type=meraki",
                                                 "type=azure"})
        missing = parts("authoritative")
        self.assertEqual(set(missing), {f"type={t}" for t in ("devices", "idrac", "vcenter", "meraki", "azure",
                                                                "external")})
        self.assertNotIn("vCenter", missing["type=devices"])
        self.assertNotIn("IP range", parts("scan_max_prefix_length")["scope_by=prefixes"])
        self.assertContains(page, 'data-help-when="type=devices"')

    def test_data_source_form_fields(self):
        add = reverse("plugins:netbox_drift:datasource_add")
        page = self.get(add)
        self.assertContains(page, 'data-show-when="type=vcenter"')
        self.assertNotContains(page, 'name="parameters"')
        base = {"type": "vcenter", "priority": 100, "schedule_type": "manual", "concurrency": 5, "timeout": 60}
        # vCenter needs its address: explained on the field.
        from virtualization.models import ClusterType

        vsphere, _ = ClusterType.objects.get_or_create(name="VMware vSphere", slug="vmware-vsphere")
        from ipam.models import Prefix

        documented = Prefix.objects.create(prefix="10.1.0.0/16")
        missing = self.client.post(add, {**base, "name": "vc"})
        self.assertEqual(missing.status_code, 200)
        self.assertIn("vcenter_host", missing.context["form"].errors)
        response = self.client.post(add, {**base, "name": "vc", "vcenter_host": "vc.example.invalid",
                                          "vcenter_port": 443, "vcenter_collect_ips": "on",
                                          "vcenter_cluster_type": vsphere.pk, "vcenter_size_units": "decimal",
                                          "scope_prefixes": [documented.pk]})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        vc = DataSource.objects.get(name="vc")
        self.assertEqual(vc.parameters, {"host": "vc.example.invalid", "port": 443, "collect_ips": True,
                                         "verify_ssl": False, "include_templates": False,
                                         "cluster_type_id": vsphere.pk, "size_units": "decimal", "host_nics": False,
                                         "skip_srm_placeholders": False, "skip_powered_off": False,
                                         "dns_from_guest": False})
        # The collector suggests the type by its current name, so renaming it in NetBox doesn't break anything.
        from ..collectors.vcenter import cluster_type_name

        ClusterType.objects.filter(pk=vsphere.pk).update(name="vSphere 8")
        self.assertEqual(cluster_type_name(vc.parameters), "vSphere 8")
        ClusterType.objects.filter(pk=vsphere.pk).update(name="VMware vSphere")
        # Older sources stored the type's name: shown as the matching type, and replaced by its ID on save.
        old = DataSource.objects.create(name="vc-old", type="vcenter",
                                        parameters={"host": "h", "cluster_type": "vmware vsphere"})
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[old.pk])
        self.assertEqual(self.get(edit).context["form"].fields["vcenter_cluster_type"].initial, vsphere.pk)
        response = self.client.post(edit, {**base, "name": "vc-old", "vcenter_host": "h",
                                           "vcenter_cluster_type": vsphere.pk})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        old.refresh_from_db()
        self.assertNotIn("cluster_type", old.parameters)
        self.assertEqual(old.parameters["cluster_type_id"], vsphere.pk)
        self.assertEqual(vc.scope_prefixes, [])  # vCenter answers for its clusters: a hidden scope isn't kept
        # External sources: the Coverage, stored as networks and picked as NetBox prefixes. A network typed in before
        # prefixes became a picker, with no NetBox prefix, is kept and mentioned.
        ext = DataSource.objects.create(name="ext", type="external", scope_prefixes=["10.1.0.0/16", "10.2.3.4/32"])
        ext_edit = reverse("plugins:netbox_drift:datasource_edit", args=[ext.pk])
        form = self.get(ext_edit).context["form"]
        self.assertEqual(form["coverage_prefixes"].value(), [documented.pk])
        self.assertIn("10.2.3.4/32", form.fields["coverage_prefixes"].help_text)
        response = self.client.post(ext_edit, {"name": "ext", "type": "external", "priority": 100,
                                               "schedule_type": "manual", "concurrency": 5, "timeout": 60,
                                               "coverage_prefixes": [documented.pk],
                                               "scope_sites": [self.fx.site.pk]})  # hidden for external: ignored
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        ext.refresh_from_db()
        self.assertEqual(ext.scope_prefixes, ["10.1.0.0/16", "10.2.3.4/32"])
        self.assertFalse(ext.scope_sites.exists())
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[vc.pk])

        # Filters and VM options: patterns and networks one per line, validated; statuses as tick boxes.
        filters = {**base, "name": "vc", "vcenter_host": "vc.example.invalid",
                   "vcenter_cluster_exclude": "^lab\n\nDC2/.*", "vcenter_vm_exclude": "(unclosed",
                   "vcenter_permitted_subnets": "10.0.0.0/8\n!10.23.42.0/24\n10.999.0.0/16",
                   "vcenter_status_preserve": ["planned", "staged"], "vcenter_dns_from_guest": "on",
                   "vcenter_skip_srm_placeholders": "on"}
        bad = self.client.post(edit, filters)
        self.assertEqual(set(bad.context["form"].errors), {"vcenter_vm_exclude", "vcenter_permitted_subnets"})
        response = self.client.post(edit, {**filters, "vcenter_vm_exclude": "^tmp-",
                                           "vcenter_permitted_subnets": "10.0.0.0/8\n! 10.23.42.0/24"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        vc.refresh_from_db()
        self.assertEqual({k: vc.parameters.get(k) for k in (
            "cluster_exclude", "vm_exclude", "permitted_subnets", "status_preserve", "dns_from_guest",
            "skip_srm_placeholders", "skip_powered_off")},
            {"cluster_exclude": ["^lab", "DC2/.*"], "vm_exclude": ["^tmp-"],
             "permitted_subnets": ["10.0.0.0/8", "!10.23.42.0/24"], "status_preserve": ["planned", "staged"],
             "dns_from_guest": True, "skip_srm_placeholders": True, "skip_powered_off": False})
        form = self.get(edit).context["form"]
        self.assertEqual(form["vcenter_cluster_exclude"].value(), "^lab\nDC2/.*")
        self.assertEqual(form["vcenter_status_preserve"].value(), ["planned", "staged"])
        # A new source starts with the recommended defaults ticked.
        form = self.get(add).context["form"]
        self.assertTrue(form["vcenter_skip_srm_placeholders"].value())
        self.assertTrue(form["vcenter_dns_from_guest"].value())

        # Device collector: target filters as fields; legacy slug filters and unknown settings survive.
        dev = DataSource.objects.create(name="devs", type="devices",
                                        targets_filter={"role": [self.fx.role.slug], "name__ic": ["sw"]},
                                        parameters={"custom_knob": 7})
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[dev.pk])
        form = self.get(edit).context["form"]
        self.assertEqual(form["target_mode"].value(), "filter")
        self.assertEqual([getattr(r, "pk", r) for r in form["target_roles"].value()], [self.fx.role.pk])
        self.assertEqual(form.fields["target_extra"].initial, {"name__ic": ["sw"]})
        response = self.client.post(edit, {"name": "devs", "type": "devices", "priority": 100,
                                           "schedule_type": "manual", "concurrency": 5, "timeout": 60,
                                           "target_mode": "filter",
                                           "target_roles": [self.fx.role.pk], "target_statuses": ["active"],
                                           "target_extra": "name__ic=sw"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        dev.refresh_from_db()
        self.assertEqual(dev.targets_filter, {"role_id": [self.fx.role.pk], "status": ["active"], "name__ic": ["sw"]})
        self.assertEqual(dev.parameters, {"custom_knob": 7})
        # Specific devices: stored as an ID list (filters dropped, sites and the like cleared), shown as such.
        devices = {"name": "devs", "type": "devices", "priority": 100, "schedule_type": "manual", "concurrency": 5,
                   "timeout": 60, "target_mode": "devices", "target_roles": [self.fx.role.pk]}
        response = self.client.post(edit, {**devices, "target_devices": [self.fx.sw1.pk, self.fx.sw2.pk]})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        dev.refresh_from_db()
        self.assertEqual(dev.targets_filter, {"id": [self.fx.sw1.pk, self.fx.sw2.pk]})
        form = self.get(edit).context["form"]
        self.assertEqual(form["target_mode"].value(), "devices")
        self.assertEqual(sorted(form["target_devices"].value()), sorted([self.fx.sw1.pk, self.fx.sw2.pk]))
        self.assertEqual(form.fields["target_extra"].initial, {})  # the ID list isn't shown as a raw filter
        from dcim.models import Site

        elsewhere = Site.objects.create(name="Elsewhere", slug="elsewhere")
        response = self.client.post(edit, {**devices, "target_devices": [self.fx.sw1.pk],
                                           "scope_sites": [elsewhere.pk], "scope_prefixes": []})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        dev.refresh_from_db()
        self.assertEqual(dev.targets_filter, {"id": [self.fx.sw1.pk]})
        self.assertFalse(dev.scope_sites.exists())  # only the picked devices: nothing hidden narrows them
        empty = self.client.post(edit, devices)
        self.assertIn("target_devices", empty.context["form"].errors)
        # Filter mode: sites, regions, tags and prefixes are filters too; with none, every device.
        response = self.client.post(edit, {**devices, "target_mode": "filter", "scope_sites": [elsewhere.pk]})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        dev.refresh_from_db()
        self.assertEqual(dev.targets_filter, {"role_id": [self.fx.role.pk]})
        self.assertEqual(list(dev.scope_sites.all()), [elsewhere])
        response = self.client.post(edit, {**devices, "target_mode": "filter", "target_roles": []})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        dev.refresh_from_db()
        self.assertEqual(dev.targets_filter, {})
        self.assertFalse(dev.scope_sites.exists())

        # Meraki: manufacturers are NetBox pickers; an old partial name shows the manufacturers it matched.
        from dcim.models import Manufacturer

        meraki = Manufacturer.objects.create(name="Cisco Meraki", slug="cisco-meraki")
        mx = DataSource.objects.create(name="mx", type="meraki",
                                       parameters={"organization_id": "1", "manufacturers": ["meraki"]})
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[mx.pk])
        form = self.get(edit).context["form"]
        self.assertEqual(form.fields["meraki_manufacturers"].initial, ["Cisco Meraki"])
        response = self.client.post(edit, {**base, "name": "mx", "type": "meraki", "meraki_organization_id": "1",
                                           "meraki_manufacturers": [meraki.name], "meraki_offline_after": 0,
                                           "meraki_role_switch": self.fx.role.pk})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        mx.refresh_from_db()
        self.assertEqual(mx.parameters["manufacturers"], ["Cisco Meraki"])
        self.assertEqual(mx.parameters["offline_after_minutes"], 0)  # 0 (report at once) is kept, not dropped
        self.assertEqual(self.get(edit).context["form"].fields["meraki_offline_after"].initial, 0)
        self.assertEqual(mx.parameters["roles"], {"switch": self.fx.role.pk})  # by ID: survives a rename
        self.assertEqual(self.get(edit).context["form"].fields["meraki_role_switch"].initial, self.fx.role.pk)
        response = self.client.post(edit, {**base, "name": "mx", "type": "meraki", "meraki_organization_id": "1"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        mx.refresh_from_db()
        self.assertNotIn("roles", mx.parameters)  # every role emptied
        # Name- and slug-keyed pickers tell the browser widget to submit that attribute, not the ID.
        html = self.get(edit).content.decode()
        self.assertRegex(html, r'<select[^>]*name="meraki_manufacturers"[^>]*ts-value-field="name"|'
                               r'<select[^>]*ts-value-field="name"[^>]*name="meraki_manufacturers"')

    def test_meraki_organisation_dropdown(self):
        """With a Meraki API key chosen, the organisation is picked from what the key can see."""
        from ..collectors.base import CollectorError

        key = Credential(name="mx-key", type="meraki_api_key")
        store_secrets(key, {"api_key": "k"})
        key.save()
        source = DataSource.objects.create(name="mx2", type="meraki", credential=key,
                                           parameters={"organization_id": "999"})
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])
        orgs = [("123", "Golf HQ"), ("456", "Lab")]
        with mock.patch("netbox_drift.collectors.meraki.list_organisations", return_value=orgs) as listed:
            form = self.get(edit).context["form"]
            self.assertEqual(listed.call_args.args[0], key)
            choices = dict(form.fields["meraki_organization_id"].choices)
            self.assertEqual(choices["123"], "Golf HQ (123)")
            self.assertIn("not visible", choices["999"])  # the saved value is never lost
            self.assertIn("data-show-when", str(form["meraki_organization_id"]))
            # The Load lists button redraws the form (HTMX) with the list, for a credential not saved yet.
            add = reverse("plugins:netbox_drift:datasource_add")
            page = self.client.post(add, {"type": "meraki", "credential": key.pk, "redrawn": "1", "_load_lists": "1"},
                                    HTTP_HX_REQUEST="true")
            self.assertIn("456", dict(page.context["form"].fields["meraki_organization_id"].choices))
            # An unticked box stays unticked after a redraw instead of returning to its default.
            self.assertFalse(page.context["form"]["meraki_collect_neighbors"].value())
            response = self.client.post(edit, {"name": "mx2", "type": "meraki", "priority": 100,
                                               "schedule_type": "manual", "concurrency": 5, "timeout": 60,
                                               "credential": key.pk, "meraki_organization_id": "456"})
            self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source.refresh_from_db()
        self.assertEqual(source.parameters["organization_id"], "456")
        # If the key can't list organisations, the ID can still be typed, with the reason shown.
        with mock.patch("netbox_drift.collectors.meraki.list_organisations",
                        side_effect=CollectorError("Meraki rejected the API key (HTTP 401).")):
            field = self.get(edit).context["form"].fields["meraki_organization_id"]
        self.assertIsInstance(field.widget, __import__("django").forms.TextInput)
        self.assertIn("HTTP 401", field.help_text)

    def test_credential_pickers_offer_only_usable_types(self):
        from django.contrib.contenttypes.models import ContentType

        from ..choices import CredentialTypeChoices as C
        from ..forms.by_address import AddressProbeForm
        from ..models import EmailSettings

        made = {t: Credential.objects.create(name=f"pick-{t}", type=t, username="u") for t in C.values()}
        api = reverse("plugins-api:netbox_drift-api:credential-list")

        def offered(**params):
            results = self.client.get(api, {"limit": 100, **params}).json()["results"]
            return {r["name"].removeprefix("pick-") for r in results if r["name"].startswith("pick-")}

        # The API filters behind the pickers.
        self.assertEqual(offered(for_source_type="azure"), {"azure_sp"})
        self.assertEqual(offered(for_source_type="vcenter"), {"vcenter", "http_basic"})
        self.assertEqual(offered(for_source_type="meraki"), {"meraki_api_key", "api_token"})
        self.assertEqual(offered(for_source_type="external"), set())
        self.assertEqual(offered(for_source_id=self.source.pk, type=list(C.FOR_DEVICES)),
                         set(C.FOR_SOURCE.get(self.source.type, ())))
        self.assertEqual(offered(), set(C.values()))

        # The pickers use them. The data source's follows the Type field in the browser.
        def params(field):
            attrs = field.widget.attrs
            return attrs.get("data-dynamic-params", "") + attrs.get("data-static-params", "")

        def form(name):
            return self.get(reverse(f"plugins:netbox_drift:{name}")).context["form"]

        field = form("datasource_add")["credential"]
        self.assertIn("for_source_type", params(field.field))
        self.assertIn('"fieldName":"type"', params(field.field).replace(" ", ""))
        self.assertNotIn("azure_sp", params(form("credentialassignment_add")["credential"].field))
        self.assertIn("snmp_v3", params(form("credentialassignment_add")["credential"].field))
        self.assertIn("http_basic", params(form("emailsettings")["password_credential"].field))
        self.assertIn("for_source_id", params(AddressProbeForm()["credential"].field))

        # Anything else is refused, whichever way it's sent.
        sources = reverse("plugins-api:netbox_drift-api:datasource-list")
        for kind, parameters, wrong, right in (
                ("azure", {"tenant_id": "example.com"}, "vcenter", "azure_sp"),
                ("vcenter", {"host": "vc.example.com"}, "azure_sp", "http_basic"),
                ("meraki", {"organization_id": "1"}, "http_basic", "api_token")):
            data = {"name": f"pick-{kind}", "type": kind, "parameters": parameters}
            response = self.client.post(sources, {**data, "credential": made[wrong].pk}, "application/json")
            self.assertEqual((response.status_code, list(response.json())), (400, ["credential"]), response.content)
            response = self.client.post(sources, {**data, "credential": made[right].pk}, "application/json")
            self.assertEqual(response.status_code, 201, response.content)
        site_type = ContentType.objects.get_for_model(self.fx.site)
        response = self.client.post(reverse("plugins:netbox_drift:credentialassignment_add"), {
            "credential": made["azure_sp"].pk, "scope_type": site_type.pk, "scope": [self.fx.site.pk],
            "scope_drawn_for": site_type.pk, "priority": 50})
        self.assertEqual(list(response.context["form"].errors), ["credential"])
        email = EmailSettings.load()
        for wrong in ("snmp_v3", "ssh_key"):
            email.password_credential = made[wrong]
            with self.assertRaisesMessage(ValidationError, "with a password"):
                email.full_clean()
        # A credential that can't be assigned to devices has no Assign button.
        for kind, shown in (("ssh_key", True), ("azure_sp", False)):
            page = self.get(made[kind].get_absolute_url()).content.decode()
            self.assertEqual(f"credential={made[kind].pk}&" in page, shown)

    def test_assign_credential_to_many_devices(self):
        from django.contrib.contenttypes.models import ContentType

        credential = Credential.objects.create(name="many", type="ssh_password", username="u")
        device_type = ContentType.objects.get_for_model(Device)
        add = reverse("plugins:netbox_drift:credentialassignment_add")
        # Links can pre-fill the devices (?scope_type=..&scope=..); they arrive already picked.
        page = self.client.get(add, {"scope_type": device_type.pk, "scope": [self.fx.sw1.pk, self.fx.sw2.pk]})
        self.assertEqual(sorted(int(v) for v in page.context["form"].initial["scope"]),
                         sorted([self.fx.sw1.pk, self.fx.sw2.pk]))
        self.assertRegex(page.content.decode(), rf'value="{self.fx.sw2.pk}"\s+selected')
        self.assertContains(page, "Devices")
        # sw1 already has it: only sw2 is added, with the same priority and tags.
        CredentialAssignment.objects.create(credential=credential, scope=self.fx.sw1)
        response = self.client.post(add, {"credential": credential.pk, "scope_type": device_type.pk,
                                          "scope": [self.fx.sw1.pk, self.fx.sw2.pk], "scope_drawn_for": device_type.pk,
                                          "priority": 50})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        assigned = CredentialAssignment.objects.filter(credential=credential, scope_type=device_type)
        # Several picked: on to the list of those (not the first one's page), counting the one already there.
        self.assertEqual(sorted(a.scope_id for a in assigned), sorted([self.fx.sw1.pk, self.fx.sw2.pk]))
        self.assertEqual(assigned.get(scope_id=self.fx.sw2.pk).priority, 50)
        pks = sorted(a.pk for a in assigned)
        self.assertEqual(response.url,
                         f"{reverse('plugins:netbox_drift:credentialassignment_list')}?id={pks[0]}&id={pks[1]}")
        two = Device.objects.create(name="sw3", site=self.fx.site, device_type=self.fx.sw1.device_type,
                                    role=self.fx.sw1.role)
        three = Device.objects.create(name="sw4", site=self.fx.site, device_type=self.fx.sw1.device_type,
                                      role=self.fx.sw1.role)
        many = self.client.post(add, {"credential": credential.pk, "scope_type": device_type.pk,
                                      "scope": [two.pk, three.pk], "scope_drawn_for": device_type.pk,
                                      "priority": 100}, follow=True)
        made = list(assigned.filter(scope_id__in=[two.pk, three.pk]).order_by("pk"))
        self.assertEqual(len(made), 2)
        self.assertEqual(many.redirect_chain[-1][0],
                         f"{reverse('plugins:netbox_drift:credentialassignment_list')}?id={made[0].pk}&id={made[1].pk}")
        texts = [str(m) for m in many.context["messages"]]
        self.assertIn("Assigned many to 2 devices.", texts)
        self.assertFalse(any(t.startswith("Created") for t in texts), texts)
        # From a device page (explicit return_url), go back there.
        back = self.client.post(f"{add}?return_url={self.fx.sw1.get_absolute_url()}",
                                {"credential": Credential.objects.create(name="other", type="ssh_password").pk,
                                 "scope_type": device_type.pk, "scope": [self.fx.sw1.pk, two.pk],
                                 "scope_drawn_for": device_type.pk, "priority": 100})
        self.assertEqual(back.url, self.fx.sw1.get_absolute_url())
        # Everything chosen already has it: nothing to add, and the form says so.
        again = self.client.post(add, {"credential": credential.pk, "scope_type": device_type.pk,
                                       "scope": [self.fx.sw1.pk, self.fx.sw2.pk], "scope_drawn_for": device_type.pk,
                                       "priority": 100})
        self.assertIn("scope", again.context["form"].errors)
        self.assertEqual(assigned.all().count(), 4)  # .all(): the queryset above has cached results

    def test_device_pages_show_drift_credentials(self):
        credential = Credential.objects.create(name="dev-cred", type="ssh_password", username="u")
        CredentialAssignment.objects.create(credential=credential, scope=self.fx.site)
        page = self.get(self.fx.sw1.get_absolute_url())
        self.assertContains(page, "Drift credentials")
        self.assertContains(page, "dev-cred")
        self.assertContains(page, "credential-assignments/add/?scope_type=")
        listing = self.get(reverse("dcim:device_list"))
        self.assertNotContains(listing, "Assign credential")

    def test_assign_credential_by_device_filter(self):
        """'Every server made by Dell': an assignment to devices matching a filter, kept up to date by itself."""
        from dcim.models import DeviceRole, DeviceType, Manufacturer

        from ..collectors.base import CredentialResolver

        dell = Manufacturer.objects.create(name="Dell", slug="dell")
        r650 = DeviceType.objects.create(manufacturer=dell, model="R650", slug="r650")
        server = DeviceRole.objects.create(name="Server", slug="server")
        dell_server = Device.objects.create(name="srv-dell", site=self.fx.site, device_type=r650, role=server)
        other_server = Device.objects.create(name="srv-other", site=self.fx.site, device_type=self.fx.sw1.device_type,
                                             role=server)
        Device.objects.create(name="dell-switch", site=self.fx.site, device_type=r650, role=self.fx.sw1.role)
        credential = Credential.objects.create(name="idrac-snmp", type="snmp_v2c")
        add = reverse("plugins:netbox_drift:credentialassignment_add")
        page = self.get(add)
        self.assertContains(page, 'data-show-when="applies_to=filter"')
        self.assertContains(page, 'name="filter_manufacturers"')
        # Both the object type and the objects picker hide when a filter is chosen.
        self.assertEqual(page.content.decode().count('data-show-when="applies_to=objects"'), 2)

        response = self.client.post(add, {"credential": credential.pk, "applies_to": "filter",
                                          "filter_roles": [server.pk], "filter_manufacturers": [dell.pk],
                                          "priority": 100})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        assignment = CredentialAssignment.objects.get(credential=credential)
        self.assertEqual((assignment.scope_type_id, assignment.scope_id), (None, None))
        self.assertEqual(assignment.device_filter, {"role_id": [server.pk], "manufacturer_id": [dell.pk]})
        self.assertEqual(str(assignment), "idrac-snmp → devices matching Role: Server · Manufacturer: Dell")

        resolver = CredentialResolver(None, ["snmp_v2c"])
        self.assertEqual(resolver.for_device(dell_server), [credential])
        self.assertEqual(resolver.for_device(other_server), [])  # a server, but not a Dell
        self.assertEqual(resolver.for_device(Device.objects.get(name="dell-switch")), [])  # a Dell, not a server

        detail = self.get(assignment.get_absolute_url())
        self.assertContains(detail, "Role: Server · Manufacturer: Dell")
        self.assertContains(detail, f"?role_id={server.pk}&amp;manufacturer_id={dell.pk}\">1 device</a>")
        listing = self.get(reverse("plugins:netbox_drift:credentialassignment_list"))
        self.assertContains(listing, "Device filter")
        self.assertContains(listing, "Role: Server · Manufacturer: Dell")
        panel = self.get(dell_server.get_absolute_url())
        self.assertContains(panel, "device filter</a> (Role: Server · Manufacturer: Dell)")

        # Editing keeps the filter; the same filter twice, or none at all, is refused.
        form = self.get(reverse("plugins:netbox_drift:credentialassignment_edit", args=[assignment.pk])) \
            .context["form"]
        self.assertEqual(form["applies_to"].value(), "filter")
        self.assertEqual([str(v.pk if hasattr(v, "pk") else v) for v in form["filter_roles"].value()], [str(server.pk)])
        again = self.client.post(add, {"credential": credential.pk, "applies_to": "filter",
                                       "filter_roles": [server.pk], "filter_manufacturers": [dell.pk],
                                       "priority": 100})
        self.assertIn("already assigned with this filter", str(again.context["form"].errors))
        empty = self.client.post(add, {"credential": credential.pk, "applies_to": "filter", "priority": 100})
        self.assertIn("Fill in at least one filter", str(empty.context["form"].errors))
        # Other NetBox filters are kept as typed.
        extra = self.client.post(add, {"credential": credential.pk, "applies_to": "filter",
                                       "filter_extra": "name__ic=srv", "priority": 100})
        self.assertEqual(extra.status_code, 302, extra.context and extra.context["form"].errors)
        self.assertEqual(CredentialAssignment.objects.get(credential=credential, device_filter__has_key="name__ic")
                         .device_filter, {"name__ic": ["srv"]})

    def test_object_pickers_instead_of_ids(self):
        """Credential assignments and suppressions pick NetBox objects instead of asking for an ID."""
        from django.contrib.contenttypes.models import ContentType

        from dcim.models import Interface, Site

        credential = Credential.objects.create(name="picker-cred", type="ssh_password", username="u")
        site_type = ContentType.objects.get_for_model(Site)
        add = reverse("plugins:netbox_drift:credentialassignment_add")
        page = self.get(add)
        self.assertNotContains(page, 'name="scope_id"')
        self.assertTrue(page.context["form"].fields["scope"].disabled)  # until a type is chosen
        # Choosing a type re-renders the form (HTMX) with a site picker.
        partial = self.client.get(add, {"scope_type": site_type.pk}, HTTP_HX_REQUEST="true")
        self.assertEqual(partial.status_code, 200)
        self.assertContains(partial, "/api/dcim/sites/")
        # A pick made for another type is dropped rather than read as a site ID.
        region_type = ContentType.objects.get(app_label="dcim", model="region")
        stale = self.client.get(add, {"scope_type": site_type.pk, "scope": self.fx.site.pk,
                                      "scope_drawn_for": region_type.pk}, HTTP_HX_REQUEST="true")
        self.assertIsNone(stale.context["form"].initial.get("scope"))
        kept = self.client.get(add, {"scope_type": site_type.pk, "scope": self.fx.site.pk,
                                     "scope_drawn_for": site_type.pk}, HTTP_HX_REQUEST="true")
        self.assertEqual([str(v) for v in kept.context["form"].initial.get("scope")], [str(self.fx.site.pk)])
        response = self.client.post(add, {"credential": credential.pk, "scope_type": site_type.pk,
                                          "scope": self.fx.site.pk, "priority": 100})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        assignment = CredentialAssignment.objects.get(credential=credential)
        self.assertEqual(assignment.scope, self.fx.site)
        form = self.get(reverse("plugins:netbox_drift:credentialassignment_edit", args=[assignment.pk])).context["form"]
        self.assertEqual(str(form["scope"].value()), str(self.fx.site.pk))
        missing = self.client.post(add, {"credential": credential.pk, "scope_type": site_type.pk, "priority": 100})
        self.assertIn("scope", missing.context["form"].errors)

        iface = Interface.objects.get(pk=self.mtu.netbox_object_id)
        iface_type = ContentType.objects.get_for_model(Interface)
        add = reverse("plugins:netbox_drift:suppression_add")
        page = self.get(add)
        self.assertNotContains(page, 'name="netbox_object_id"')
        self.assertIn("mtu", [value for value, _ in page.context["form"].fields["field"].choices])
        response = self.client.post(add, {"name": "one port", "reason": "lab", "enabled": "on",
                                          "netbox_object_type": iface_type.pk, "netbox_object": iface.pk,
                                          "netbox_object_drawn_for": iface_type.pk, "field": "mtu"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        suppression = Suppression.objects.get(name="one port")
        self.assertEqual((suppression.netbox_object_type_id, suppression.netbox_object_id, suppression.field),
                         (iface_type.pk, iface.pk, "mtu"))
        self.assertTrue(suppression.matches(self.mtu))

    def test_credential_form_stores_secret(self):
        response = self.client.post(reverse("plugins:netbox_drift:credential_add"), {
            "name": "form-cred", "type": "ssh_password", "username": "netops", "backend": "local",
            "password": "typed-in-form", "options": "{}"})
        self.assertEqual(response.status_code, 302, response.content[:800])
        credential = Credential.objects.get(name="form-cred")
        self.assertEqual(credential.get_secrets()["password"], "typed-in-form")
        response = self.client.post(reverse("plugins:netbox_drift:credential_edit", args=[credential.pk]), {
            "name": "form-cred", "type": "ssh_password", "username": "netops2", "backend": "local", "options": "{}"})
        self.assertEqual(response.status_code, 302)
        credential.refresh_from_db()
        self.assertEqual(credential.get_secrets()["password"], "typed-in-form")  # blank keeps the secret
        bad = self.client.post(reverse("plugins:netbox_drift:credential_add"), {
            "name": "bad", "type": "snmp_v2c", "backend": "local", "password": "x", "options": "{}"})
        self.assertEqual(bad.status_code, 200)  # password not valid for SNMP

    def test_credential_form_shows_vault_errors(self):
        """A vault that refuses the write puts its reason on the form, instead of a server error."""
        from ..secrets import VaultError

        data = {"name": "kv-cred", "type": "http_basic", "backend": "azure_reference", "vault_name": "kv-one",
                "vault_secret_name": "sw", "password": "typed-in-form"}
        add = reverse("plugins:netbox_drift:credential_add")
        with mock.patch("netbox_drift.secrets.backends.AzureReferenceBackend.set", side_effect=VaultError("refused")):
            response = self.client.post(add, data)
        self.assertContains(response, "refused")
        self.assertNotContains(response, "typed-in-form")
        self.assertFalse(Credential.objects.filter(name="kv-cred").exists())
        response = self.client.post(add, {**data, "vault_name": "attacker.example.com/#"})
        self.assertIn("vault_name", response.context["form"].errors)

    @drift_settings(onepassword_token_file=None, onepassword_token_env="DRIFT_TEST_UNSET")
    def test_credential_form_for_1password(self):
        """Without a service account the fields stay text boxes and say why."""
        add = reverse("plugins:netbox_drift:credential_add")
        self.assertContains(self.get(f"{add}?backend=onepassword_item"), "No 1Password service account is configured")
        data = {"name": "op-cred", "type": "ssh_password", "backend": "onepassword_item", "vault_name": "Network",
                "vault_secret_name": "core switches", "password": "typed-before-choosing"}
        response = self.client.post(add, data)
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        credential = Credential.objects.get(name="op-cred")
        self.assertEqual((credential.ciphertext, credential.secret_fields_set), ("", []))  # hidden field ignored
        page = self.get(credential.get_absolute_url())
        self.assertContains(page, "in vault")
        self.assertContains(page, "From 1Password")
        env = {**data, "name": "op-env", "backend": "onepassword_env", "variable_username": "WHO",
               "variable_enable_secret": "Enable-1", "variable_community": "not for this type"}
        response = self.client.post(add, env)
        self.assertIn("variable_password", response.context["form"].errors)  # the main secret, by its own field
        response = self.client.post(add, {**env, "variable_password": "My Pass"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        credential = Credential.objects.get(name="op-env")
        self.assertEqual(credential.vault_variables,
                         {"password": "My Pass", "username": "WHO", "enable_secret": "Enable-1"})
        self.assertContains(self.get(credential.get_absolute_url()), "Enable-1")
        form = self.get(reverse("plugins:netbox_drift:credential_edit", args=[credential.pk])).context["form"]
        self.assertEqual([form.fields[f"variable_{n}"].initial for n in ("username", "password", "enable_secret")],
                         ["WHO", "My Pass", "Enable-1"])
        form = self.get(add).context["form"]
        self.assertNotIn("onepassword", form.fields["password"].widget.attrs["data-show-when"])

    def test_editing_1password_variables_keeps_the_saved_ones(self):
        credential = Credential.objects.create(
            name="op-vars", type="ssh_password", backend="onepassword_env", vault_name="e1", vault_secret_name="pw-1",
            options={"variables": {"username": "WHO", "enable_secret": "Enable-1"}})
        self.assertEqual(credential.vault_variable_rows,
                         [("Username", "WHO"), ("Password", "pw-1"), ("Enable secret", "Enable-1")])
        edit = reverse("plugins:netbox_drift:credential_edit", args=[credential.pk])
        onepassword = "netbox_drift.secrets.onepassword."
        with mock.patch(onepassword + "list_containers", return_value=[("e1", "Drift", "")]), \
                mock.patch(onepassword + "list_entries", return_value=[(n, n, "") for n in ("Enable-1", "WHO", "pw-1")]):
            page = self.get(edit)
            for name in ("Enable-1", "WHO", "pw-1"):
                self.assertContains(page, f'<option value="{name}" selected>{name}</option>', count=1, html=True)
            form = page.context["form"]
            values = {name: form[name].value() for name in form.fields}
            response = self.client.post(edit, {k: v for k, v in values.items() if v not in (None, "", [])})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        saved = credential.vault_variables
        credential = Credential.objects.get(pk=credential.pk)
        self.assertEqual(credential.vault_variables, saved)

    def test_credential_form_lists_1password(self):
        add = reverse("plugins:netbox_drift:credential_add")
        vaults, items = [("v1", "Network", ""), ("v2", "Servers", "")], [("i1", "core switches", "Login")]
        onepassword = "netbox_drift.secrets.onepassword."
        with mock.patch(onepassword + "list_containers", return_value=vaults), \
                mock.patch(onepassword + "list_entries", return_value=items) as entries:
            form = self.get(f"{add}?backend=onepassword_item&vault_name=v1").context["form"]
            self.assertEqual([c[1] for c in form.fields["vault_name"].choices], ["---------", "Network", "Servers"])
            self.assertEqual(form.fields["vault_secret_name"].choices[1], ("i1", "core switches (Login)"))
            entries.assert_called_with("onepassword_item", "v1")
            self.assertEqual((form.fields["vault_name"].label, form.fields["vault_secret_name"].label), ("Vault", "Item"))
            for name in ("backend", "vault_name"):  # a redraw sends the form in the URL: never a secret
                skipped = form.fields[name].widget.attrs["hx-params"].removeprefix("not ").split(",")
                self.assertEqual(set(skipped), set(CredentialTypeChoices.ALL_SECRET_FIELDS))
            # Choices made for another backend or vault are dropped on a redraw.
            redraw = f"{add}?redrawn=1&vault_name=v2&vault_secret_name=i1&vault_drawn_for=v1"
            form = self.get(f"{redraw}&backend=onepassword_item&backend_drawn_for=onepassword_item").context["form"]
            self.assertEqual((form.initial["vault_name"], form.initial["vault_secret_name"]), ("v2", ""))
            form = self.get(f"{redraw}&backend=onepassword_item&backend_drawn_for=azure_reference").context["form"]
            self.assertEqual(form.initial["vault_name"], "")
            response = self.client.post(add, {"name": "op-list", "type": "ssh_password", "backend": "onepassword_item",
                                              "vault_name": "v1", "vault_secret_name": "i1"})
            self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
            credential = Credential.objects.get(name="op-list")
            self.assertEqual((credential.vault_name, credential.vault_label), ("v1", "Network"))
            page = self.get(credential.get_absolute_url())
            self.assertContains(page, "core switches")
            # Saved by name through the API: the form finds the matching entry.
            Credential.objects.filter(pk=credential.pk).update(vault_name="Servers", vault_secret_name="gone")
            form = self.get(reverse("plugins:netbox_drift:credential_edit", args=[credential.pk])).context["form"]
            self.assertEqual(form.initial["vault_name"], "v2")
            self.assertIn(("gone", "gone (not found in 1Password)"), form.fields["vault_secret_name"].choices)

    def test_widgets_render(self):
        request = mock.Mock(user=self.user)
        for widget in (OpenDeviationsWidget(), NewestDeviationsWidget(), SourceHealthWidget(), DriftTrendWidget()):
            html = widget.render(request)
            self.assertIsInstance(html, str)
        self.assertIn(self.mtu.name[:20], NewestDeviationsWidget().render(request))
        _ = Snapshot

    # Deviations menu inspection fixes (V1-V17) ------------------------------------------------------------------

    def test_headline_problem_and_no_fix_note(self):
        d = Deviation(message="No cable; LLDP neighbour sw9 e1 · no fix: record which port it is first")
        self.assertEqual(d.problem, "No cable; LLDP neighbour sw9 e1")
        self.assertEqual(d.no_fix_note, "Record which port it is first")
        self.assertEqual(d.headline, "No cable; LLDP neighbour sw9 e1")
        long = Deviation(message="Short first sentence. " + ("Then a long explanation " * 10).strip())
        self.assertEqual(long.headline, "Short first sentence.")
        self.assertEqual(long.problem, long.message)
        self.assertEqual(long.no_fix_note, "")

    def test_display_name_says_a_matching_label_once(self):
        from dcim.models import Interface

        from ..engine.checks import display_name

        self.assertEqual(display_name(Interface(name="eth0", label="ETH0")), "eth0")
        self.assertNotEqual(display_name(Interface(name="eth0", label="uplink")), "eth0")

    def test_issue_descriptions(self):
        from ..views.deviation_groups import _issue_description

        self.assertEqual(_issue_description(self.mtu), "An interface's MTU differs from NetBox.")

    def test_action_pages_explain_the_action(self):
        page = self.get(reverse("plugins:netbox_drift:deviation_action", args=[self.mtu.pk, "acknowledge"]))
        self.assertContains(page, "<title>Acknowledge deviation")
        self.assertContains(page, "immediate alerts stop repeating")
        self.assertContains(page, self.mtu.issue_name)
        confirm = self.client.post(reverse("plugins:netbox_drift:deviation_bulk_action", args=["dismiss"]),
                                   {"pk": [self.mtu.pk, self.config.pk]}).content.decode()
        self.assertNotIn('<h2 class="card-header">Dismiss', confirm)  # one title, not repeated on the card
        self.assertIn("takes it off the open list", confirm)

    def test_detail_links_the_deviation_to_fix_first(self):
        Deviation.objects.filter(pk=self.config.pk).update(
            message="Config differs · no fix: tie the adapter to its port first", proposed_change=None, kind="missing",
            field_diffs={"text": {"label": "Config", "related": self.mtu.key_str}})
        detail = self.get(self.config.get_absolute_url())
        self.assertEqual(detail.context["related_first"], self.mtu)
        self.assertContains(detail, "No automatic fix yet.")
        self.assertContains(detail, "Tie the adapter to its port first")
        self.assertContains(detail, self.mtu.get_absolute_url())

    def test_devices_view_counts_devices_apart(self):
        Deviation.objects.filter(pk=self.config.pk).update(device=None, virtual_machine=None)
        page = self.get(reverse("plugins:netbox_drift:deviation_list") + "?view=devices")
        groups = page.context["groups"]
        self.assertEqual(page.context["device_count"], sum(1 for g in groups if g["object"] is not None))
        self.assertEqual(page.context["unplaced"], 1)
        self.assertContains(page, "and 1 deviation on neither")

    def test_review_page_groups_by_device(self):
        from ..views.deviations import _natural

        pks = list(Deviation.objects.filter(field="mtu", status="open").values_list("pk", flat=True))
        review = self.client.post(reverse("plugins:netbox_drift:deviation_review"), {"pk": pks})
        self.assertFalse(review.context["has_inputs"])  # no fix needs an input: no Inputs column
        html = review.content.decode()
        self.assertNotIn("<th>Inputs</th>", html)
        self.assertNotIn("<th>Device / VM</th>", html)
        self.assertIn(f"<strong>{self.fx.sw1}</strong>", html)
        names = [(str(d.device), _natural(d.name)) for d in review.context["deviations"]]
        self.assertEqual(names, sorted(names))

    def test_fix_popup_include_box_is_not_an_input(self):
        """Regression: a fix's own tick inputs (e.g. a prefix 'confirm') were taken for its include box."""
        modal = self.get(reverse("plugins:netbox_drift:deviation_quick_apply", args=[self.mtu.pk])).content.decode()
        self.assertIn('querySelector("input.drift-include")', modal)

    def test_filters_button_counts_set_filters(self):
        page = self.get(reverse("plugins:netbox_drift:deviation_list") + "?kind=mismatch&has_fix=true")
        self.assertEqual(page.context["quick"]["filter_count"], 2)
        self.assertContains(page, "Filters (2)")
