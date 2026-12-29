"""Deviation actions outside a run: return links, which statuses an action accepts, assignees, suppression limits."""
from django.urls import reverse
from rest_framework.test import APIClient

from users.models import User
from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..models import Deviation, Suppression
from .test_remediation import grant
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source


@drift_settings()
class DeviationActionTests(TestCase):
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
        grant(self.user, ["view", "change", "apply"], Deviation)
        self.api = APIClient()
        self.api.force_authenticate(self.user)

    def status(self, deviation):
        return Deviation.objects.get(pk=deviation.pk).status

    def action(self, name, deviation=None, **data):
        url = reverse("plugins:netbox_drift:deviation_action", args=[(deviation or self.mtu).pk, name])
        return self.client.post(url, data, follow=True)

    def bulk(self, name, *deviations, **data):
        url = reverse("plugins:netbox_drift:deviation_bulk_action", args=[name])
        return self.client.post(url, {"pk": [d.pk for d in deviations], **data}, follow=True)

    # Return links

    def test_review_page_only_links_back_to_local_pages(self):
        url = reverse("plugins:netbox_drift:deviation_review")
        back = reverse("plugins:netbox_drift:deviation_list")
        for bad in ("javascript:void(0)", "https://example.com/", "//example.com/"):
            for response in (self.client.get(url, {"pk": self.mtu.pk, "return_url": bad}),
                             self.client.post(url, {"pk": [self.mtu.pk], "return_url": bad})):
                self.assertEqual(response.context["return_url"], back)
                self.assertNotContains(response, bad)
        response = self.client.get(url, {"pk": self.mtu.pk, "return_url": self.mtu.get_absolute_url()})
        self.assertEqual(response.context["return_url"], self.mtu.get_absolute_url())

    # Statuses

    def test_fixed_deviations_cannot_be_dismissed_or_acknowledged(self):
        for status in S.FIXED:
            Deviation.objects.filter(pk=self.mtu.pk).update(status=status)
            for name in ("dismiss", "acknowledge"):
                with self.subTest(status=status, action=name):
                    self.assertContains(self.action(name, note="no"), f"Can&#x27;t {name}")
                    self.assertEqual(self.status(self.mtu), status)
                    api = self.api.post(reverse(f"plugins-api:netbox_drift-api:deviation-{name}", args=[self.mtu.pk]),
                                        {"note": "no"}, format="json")
                    self.assertEqual(api.status_code, 400, api.content)
                    self.assertEqual(self.status(self.mtu), status)
        self.assertFalse(self.mtu.events.filter(event__in=("dismissed", "acknowledged")).exists())

    def test_pages_do_not_offer_dismiss_for_applied(self):
        Deviation.objects.filter(pk=self.mtu.pk).update(status=S.APPLIED)
        dismiss = reverse("plugins:netbox_drift:deviation_action", args=[self.mtu.pk, "dismiss"])
        self.assertNotContains(self.client.get(self.mtu.get_absolute_url()), dismiss)
        rows = self.client.get(reverse("plugins:netbox_drift:deviation_list") + f"?view=rows&id={self.mtu.pk}")
        self.assertContains(rows, self.mtu.get_absolute_url())
        self.assertNotContains(rows, dismiss)

    def test_usual_transitions_still_work(self):
        self.action("acknowledge", note="looking")
        self.assertEqual(self.status(self.mtu), S.ACKNOWLEDGED)
        self.action("dismiss", note="expected")
        self.assertEqual(self.status(self.mtu), S.DISMISSED)
        self.action("reopen")
        self.assertEqual(self.status(self.mtu), S.OPEN)
        self.assertContains(self.action("reopen"), "Can&#x27;t reopen")
        Deviation.objects.filter(pk=self.mtu.pk).update(status=S.SUPPRESSED)
        self.action("dismiss", note="expected")
        self.assertEqual(self.status(self.mtu), S.DISMISSED)

    def test_bulk_action_leaves_out_what_it_cannot_change(self):
        Deviation.objects.filter(pk=self.mtu.pk).update(status=S.APPLIED)
        response = self.bulk("dismiss", self.mtu, self.vlan, _confirm="1", note="expected")
        self.assertEqual((self.status(self.mtu), self.status(self.vlan)), (S.APPLIED, S.DISMISSED))
        self.assertContains(response, "Dismissed 1 deviation.")
        self.assertContains(response, "1 left as it was")

    def test_unknown_bulk_action_is_refused(self):
        for data in ({}, {"_confirm": "1", "note": "x"}):
            for name in ("explode", "comment", "unassign"):
                self.assertEqual(self.bulk(name, self.mtu, **data).status_code, 404)
        self.assertFalse(self.mtu.events.filter(event="comment").exists())

    # Assignees

    def test_only_assignable_users_can_be_assigned(self):
        colleague = User.objects.create(username="colleague")
        left = User.objects.create(username="left", is_active=False)
        url = reverse("plugins-api:netbox_drift-api:deviation-acknowledge", args=[self.mtu.pk])

        def assign(user):
            self.action("acknowledge", assigned_to=user.pk)
            page = Deviation.objects.get(pk=self.mtu.pk).assigned_to
            Deviation.objects.filter(pk=self.mtu.pk).update(assigned_to=None)
            code = self.api.post(url, {"assigned_to": user.pk}, format="json").status_code
            api = Deviation.objects.get(pk=self.mtu.pk).assigned_to
            Deviation.objects.filter(pk=self.mtu.pk).update(assigned_to=None)
            return page, api, code

        self.assertEqual(assign(colleague), (None, None, 400))  # the picker doesn't list users they can't view
        self.assertEqual(assign(self.user), (self.user, self.user, 200))
        grant(self.user, ["view"], User)
        self.user = User.objects.get(pk=self.user.pk)
        self.api.force_authenticate(self.user)
        self.assertEqual(assign(colleague), (colleague, colleague, 200))
        self.assertEqual(assign(left), (None, None, 400))

    # Suppressions

    def suppress(self, url_name, args=(), **data):
        return self.client.post(reverse(f"plugins:netbox_drift:{url_name}", args=args),
                                {"name": "MTU", "match": "object", "reason": "known", **data}, follow=True)

    def test_suppressions_respect_object_permission_constraints(self):
        grant(self.user, ["add"], Suppression, constraints={"name__startswith": "Lab"})
        response = self.suppress("deviation_suppress", [self.mtu.pk])
        self.assertContains(response, "Object permission constraints")
        response = self.suppress("deviation_bulk_suppress", pk=[self.mtu.pk, self.vlan.pk], _confirm="1")
        self.assertContains(response, "Object permission constraints")
        self.assertFalse(Suppression.objects.exists())
        self.assertEqual((self.status(self.mtu), self.status(self.vlan)), (S.OPEN, S.OPEN))
        self.suppress("deviation_suppress", [self.mtu.pk], name="Lab MTU")
        self.assertEqual(Suppression.objects.get().name, "Lab MTU")
        self.assertEqual(self.status(self.mtu), S.SUPPRESSED)

    def test_changing_a_suppression_respects_constraints(self):
        suppression = Suppression.objects.create(name="Lab", kind="mismatch", field="mtu", reason="known")
        grant(self.user, ["view", "change"], Suppression, constraints={"enabled": True})
        url = reverse("plugins:netbox_drift:suppression_change", args=[suppression.pk, "disable"])
        self.assertContains(self.client.post(url, follow=True), "Object permission constraints")
        suppression.refresh_from_db()
        self.assertTrue(suppression.enabled)
