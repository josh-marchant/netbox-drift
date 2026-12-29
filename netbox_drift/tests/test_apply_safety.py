"""Runs apply what was reviewed, once, for a user still allowed to; a dry or failed run says what it did."""
from unittest import mock

from django.urls import reverse
from rest_framework.test import APIClient

from core.models import ObjectChange
from dcim.models import Interface
from users.models import ObjectPermission
from utilities.testing import TestCase

from .. import branching
from ..choices import DeviationStatusChoices as S
from ..models import Deviation, RemediationRun
from ..remediation.apply import ApplyError, create_run, execute_run, proposal_digest
from .test_remediation import grant
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source


@drift_settings()
class ApplySafetyTests(TestCase):
    user_permissions = ()

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000
            obs[1]["data"]["untagged_vlan"] = 20

        ingest_and_process(make_source(), device_envelope(cls.fx, key="r1", mutate=mutate))

    def setUp(self):
        super().setUp()
        self.mtu = Deviation.objects.get(field="mtu")
        self.vlan = Deviation.objects.get(field="untagged_vlan")
        self.iface = Interface.objects.get(pk=self.mtu.netbox_object_id)
        self.apply_permission = grant(self.user, ["view", "change", "apply"], Deviation)
        self.target = {"target": "live"} if branching.enabled() else {}

    def allow_interfaces(self):
        grant(self.user, ["view", "add", "change", "delete"], Interface)

    def mtu_now(self):
        return Interface.objects.get(pk=self.iface.pk).mtu

    def propose(self, mtu):
        """The next collection proposes another value."""
        change = {**self.mtu.proposed_change, "fields": {"mtu": mtu}}
        Deviation.objects.filter(pk=self.mtu.pk).update(proposed_change=change)

    def digests(self, *deviations):
        return [f"{d.pk}:{proposal_digest(d)}" for d in deviations]

    # What was reviewed is what's applied

    def test_review_page_refuses_a_fix_that_changed(self):
        self.allow_interfaces()
        url = reverse("plugins:netbox_drift:deviation_review")
        page = self.client.get(url, {"pk": self.mtu.pk})
        self.assertContains(page, f'name="digest" value="{self.digests(self.mtu)[0]}"')
        data = {"pk": [self.mtu.pk], "_apply": "1", "digest": self.digests(self.mtu), **self.target}
        self.propose(1400)
        response = self.client.post(url, data)
        self.assertContains(response, "changed since you reviewed")
        self.assertFalse(RemediationRun.objects.exists())
        # The page shown again carries the new proposal, which can then be applied.
        self.mtu.refresh_from_db()
        data["digest"] = self.digests(self.mtu)
        self.assertContains(response, data["digest"][0])
        self.assertEqual(self.client.post(url, data).status_code, 302)
        self.assertEqual(self.mtu_now(), 1400)

    def test_review_page_refuses_a_fix_that_was_not_shown(self):
        self.allow_interfaces()
        response = self.client.post(reverse("plugins:netbox_drift:deviation_review"), {
            "pk": [self.mtu.pk, self.vlan.pk], "_apply": "1", "digest": self.digests(self.mtu), **self.target})
        self.assertContains(response, "changed since you reviewed")
        self.assertFalse(RemediationRun.objects.exists())

    def test_fix_pop_up_refuses_a_fix_that_changed(self):
        self.allow_interfaces()
        url = reverse("plugins:netbox_drift:deviation_quick_apply", args=[self.mtu.pk])
        digest = self.digests(self.mtu)
        self.assertContains(self.client.get(url), f'name="digest" value="{digest[0]}"')
        self.propose(1400)
        self.assertContains(self.client.post(url, {"digest": digest, **self.target}), "changed since you reviewed")
        self.assertEqual(self.mtu_now(), 1500)
        self.mtu.refresh_from_db()
        response = self.client.post(url, {"digest": self.digests(self.mtu), **self.target})
        self.assertEqual(response.status_code, 204)

    def test_queued_run_skips_a_fix_that_changed(self):
        self.allow_interfaces()
        run = create_run(self.user, [self.mtu, self.vlan])
        self.propose(1400)
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.assertEqual(self.mtu_now(), 1500)
        self.assertIn("changed since you reviewed", run.results[str(self.mtu.pk)]["error"])
        self.assertIn("review", run.error)
        self.mtu.refresh_from_db()
        self.vlan.refresh_from_db()
        self.assertEqual((self.mtu.status, self.vlan.status), (S.OPEN, S.APPLIED))

    def test_queued_run_skips_a_fix_closed_meanwhile(self):
        self.allow_interfaces()
        run = create_run(self.user, [self.mtu])
        Deviation.objects.filter(pk=self.mtu.pk).update(status=S.DISMISSED)
        execute_run(run)
        self.assertEqual((run.status, self.mtu_now()), ("failed", 1500))
        self.assertIn("dismissed", run.error)
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, S.DISMISSED)

    def test_api_digests_are_optional_and_checked(self):
        self.allow_interfaces()
        api = APIClient()
        api.force_authenticate(self.user)
        detail = reverse("plugins-api:netbox_drift-api:deviation-detail", args=[self.mtu.pk])
        digest = api.get(detail).data["proposal_digest"]
        self.assertEqual(digest, proposal_digest(self.mtu))
        self.propose(1400)
        one = reverse("plugins-api:netbox_drift-api:deviation-apply", args=[self.mtu.pk])
        bulk = reverse("plugins-api:netbox_drift-api:deviation-bulk-apply")
        for url, data in ((one, {"digest": digest}),
                          (bulk, {"deviations": [self.mtu.pk], "digests": {str(self.mtu.pk): digest}})):
            response = api.post(url, {**self.target, **data}, format="json")
            self.assertEqual(response.status_code, 400)
            self.assertIn("changed since you reviewed", str(response.data))
        response = api.post(bulk, {**self.target, "deviations": [self.mtu.pk]}, format="json")
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data["inputs"], {})  # Drift's own bookkeeping isn't shown as an input
        self.assertEqual(self.mtu_now(), 1400)

    # Once, and only while the user may

    def test_run_executes_once(self):
        self.allow_interfaces()
        run = create_run(self.user, [self.mtu])
        duplicate = RemediationRun.objects.get(pk=run.pk)
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        Interface.objects.filter(pk=self.iface.pk).update(mtu=1500)
        Deviation.objects.filter(pk=self.mtu.pk).update(status=S.OPEN)
        with self.assertRaisesMessage(ApplyError, "already"):
            execute_run(duplicate)
        self.assertEqual(self.mtu_now(), 1500)
        self.assertEqual(RemediationRun.objects.get(pk=run.pk).status, "completed")
        RemediationRun.objects.filter(pk=run.pk).update(status="running")
        with self.assertRaises(ApplyError):
            execute_run(RemediationRun.objects.get(pk=run.pk))

    def test_run_is_refused_when_the_user_lost_access(self):
        self.allow_interfaces()

        def queued(change):
            run = create_run(self.user, [self.mtu])
            change()
            execute_run(RemediationRun.objects.get(pk=run.pk))
            run.refresh_from_db()
            self.assertEqual((run.status, self.mtu_now()), ("failed", 1500))
            self.assertIsNotNone(run.finished)
            return run.error

        self.assertIn("permission", queued(lambda: ObjectPermission.objects.filter(
            pk=self.apply_permission.pk).update(enabled=False)))
        ObjectPermission.objects.filter(pk=self.apply_permission.pk).update(enabled=True)
        users = type(self.user).objects.filter(pk=self.user.pk)
        self.assertIn("no longer active", queued(lambda: users.update(is_active=False)))
        users.update(is_active=True)
        self.assertIn("no longer active", queued(
            lambda: RemediationRun.objects.update(user=None)))

    # Dry runs and failures

    def test_dry_run_leaves_a_stale_fix_as_it_was(self):
        self.allow_interfaces()
        Interface.objects.filter(pk=self.iface.pk).update(mtu=1600)
        changes, events = ObjectChange.objects.count(), self.mtu.events.count()
        run = create_run(self.user, [self.mtu, self.vlan], dry_run=True)
        execute_run(run)
        self.assertEqual(run.status, "dry_run")
        self.assertTrue(run.results[str(self.mtu.pk)]["skipped"])
        self.mtu.refresh_from_db()
        self.assertEqual((self.mtu.status, self.mtu.events.count()), (S.OPEN, events))
        self.assertEqual(list(ObjectChange.objects.order_by("pk")[changes:].values_list(
            "changed_object_type__model", flat=True)), ["remediationrun"])

    def test_failed_run_reports_earlier_fixes_as_rolled_back(self):
        grant(self.user, ["view", "change"], Interface, constraints={"pk": self.vlan.netbox_object_id})
        first, second = sorted((self.mtu, self.vlan), key=lambda d: d.pk)
        if first == self.mtu:  # the permitted one goes first
            Deviation.objects.filter(pk=self.mtu.pk).update(object_type="vlan")
        run = create_run(self.user, [self.mtu, self.vlan])
        execute_run(run)
        self.assertEqual(run.status, "failed")
        result = run.results[str(self.vlan.pk)]
        self.assertEqual((result["ok"], result["rolled_back"]), (False, True))
        self.assertIn(f"Deviation {self.mtu.pk}:", run.error)  # the one that failed, not the one undone
        self.assertEqual(Interface.objects.get(pk=self.vlan.netbox_object_id).untagged_vlan, self.fx.vlan10)
        grant(self.user, ["view"], RemediationRun)
        self.assertContains(self.client.get(run.get_absolute_url()), "rolled back")
        response = self.client.post(reverse("plugins:netbox_drift:deviation_review"), {
            "pk": [self.mtu.pk, self.vlan.pk], "_apply": "1", **self.target})
        self.assertContains(response, "rolled back</span>")
        self.assertNotContains(response, '<span class="text-success">ok</span>')

    def test_job_reports_a_duplicate_without_touching_the_run(self):
        from ..jobs import RemediationJob

        self.allow_interfaces()
        run = create_run(self.user, [self.mtu])
        execute_run(run)
        with self.assertRaises(ApplyError), mock.patch("netbox_drift.engine.collect_now.after_apply") as check:
            RemediationJob(mock.Mock()).run(run_id=run.pk, check_after=True)
        check.assert_not_called()
