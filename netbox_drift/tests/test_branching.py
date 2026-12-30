"""netbox-branching support: plugin models stay on main; apply to a branch; merge and revert tracking."""
import os
import unittest

from django.apps import apps
from django.db import connections
from django.test import SimpleTestCase, TransactionTestCase

from core.models import ObjectType
from dcim.models import Interface
from users.models import ObjectPermission, User

from ..choices import DeviationStatusChoices as S
from ..models import Deviation
from ..remediation.apply import create_run, execute_run
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source

BRANCHING = apps.is_installed("netbox_branching")


class BranchingLoadedTests(SimpleTestCase):
    @unittest.skipUnless(os.environ.get("ENABLE_BRANCHING") == "true", "netbox-branching was not asked for")
    def test_branching_is_loaded(self):
        """NetBox only warns about a plugin that doesn't support its version, and every branching test would skip."""
        self.assertTrue(BRANCHING, "NetBox didn't load netbox-branching: is this version made for this NetBox?")


@unittest.skipUnless(BRANCHING, "netbox-branching is not installed")
@drift_settings()
class BranchingTests(TransactionTestCase):
    serialized_rollback = False

    def setUp(self):
        from netbox_branching.models import Branch

        self.Branch = Branch
        self.fx = Fixtures(suffix="b")
        self.user = User.objects.create(username="brancher", is_superuser=True)
        source = make_source("branch-source")

        def mtu(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        ingest_and_process(source, device_envelope(self.fx, key="br", mutate=mtu))
        self.deviation = Deviation.objects.get(field="mtu")
        self.iface = Interface.objects.get(pk=self.deviation.netbox_object_id)

    def tearDown(self):
        aliases = set()
        for branch in self.Branch.objects.all():
            aliases.add(branch.connection_name)
            try:
                branch.deprovision()
            except Exception:
                pass
        # Branch connections are only closed on request signals, which these tests don't send; left open, they stop
        # the test database being dropped at the end of the run.
        try:
            from netbox_branching.utilities import _get_tracked_branch_aliases
            aliases |= set(_get_tracked_branch_aliases())
        except ImportError:
            pass
        for alias in aliases:
            connections[alias].close()
            connections[alias].close_pool()  # NetBox 4.7's docker image pools connections: close() only returns them
        super().tearDown()

    def test_plugin_models_are_exempt(self):
        from netbox_branching.utilities import supports_branching

        for model in apps.get_app_config("netbox_drift").get_models():
            self.assertFalse(supports_branching(model), model)
        self.assertTrue(supports_branching(Interface))

    def test_apply_to_new_branch_then_merge(self):
        run = create_run(self.user, [self.deviation], target="branch", branch_name="drift-fixes")
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.iface.refresh_from_db()
        self.assertEqual(self.iface.mtu, 1500)  # main untouched
        branch = self.Branch.objects.get(name="drift-fixes")
        from netbox_branching.utilities import activate_branch

        with activate_branch(branch):
            self.assertEqual(Interface.objects.get(pk=self.iface.pk).mtu, 9000)
            # Plugin data is never copied into the branch.
            self.assertEqual(Deviation.objects.get(pk=self.deviation.pk).status, S.APPLIED_PENDING)
        self.deviation.refresh_from_db()
        self.assertEqual((self.deviation.status, self.deviation.branch_id), (S.APPLIED_PENDING, branch.pk))
        branch.merge(user=self.user)
        self.iface.refresh_from_db()
        self.assertEqual(self.iface.mtu, 9000)
        self.deviation.refresh_from_db()
        self.assertEqual(self.deviation.status, S.APPLIED)
        self.assertTrue(self.deviation.events.filter(event="merged").exists())

    def test_branch_removed_unmerged_reopens(self):
        from ..branching import sync_branch_states

        run = create_run(self.user, [self.deviation], target="branch", branch_name="abandoned")
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        branch = self.Branch.objects.get(name="abandoned")
        self.Branch.objects.filter(pk=branch.pk).update(status="archived")
        sync_branch_states()
        self.deviation.refresh_from_db()
        self.assertEqual(self.deviation.status, S.OPEN)

    def test_existing_branch_and_permissions(self):
        branch = self.Branch(name="existing", owner=self.user)
        branch.save(provision=False)
        branch.provision(user=self.user)
        branch.refresh_from_db()
        limited = User.objects.create(username="limited")
        permission = ObjectPermission.objects.create(name="apply-only", actions=["view", "apply"])
        permission.object_types.add(ObjectType.objects.get_for_model(Deviation))
        permission.users.add(limited)
        permission = ObjectPermission.objects.create(name="view-branches", actions=["view"])
        permission.object_types.add(ObjectType.objects.get_for_model(self.Branch))
        permission.users.add(limited)
        run = create_run(limited, [self.deviation], target="branch", branch_id=branch.pk)
        execute_run(run)
        self.assertEqual(run.status, "failed")  # target-model permission is still checked inside the branch
        run = create_run(self.user, [self.deviation], target="branch", branch_id=branch.pk)
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)

    def test_review_page_branch_selection(self):
        from django.test import Client
        from django.urls import reverse

        branch = self.Branch(name="review-branch", owner=self.user)
        branch.save(provision=False)
        branch.provision(user=self.user)
        unready = self.Branch(name="not-provisioned", owner=self.user)
        unready.save(provision=False)
        client = Client()
        client.force_login(self.user)
        url = reverse("plugins:netbox_drift:deviation_review")
        html = client.get(url + f"?pk={self.deviation.pk}").content.decode()
        self.assertIn('class="form-check-input drift-target" type="radio"', html)
        self.assertNotIn('type="radio" name="target" value="live" required id="id_target_0" class="form-control"', html)
        select = html[html.index('name="branch" id="id_branch"'):]
        select = select[:select.index("</select>")]
        self.assertIn(f'<option value="{branch.pk}"', select)
        self.assertNotIn("not-provisioned", select)  # only ready branches can be written to
        # No target chosen: refused, nothing written.
        response = client.post(url, {"pk": [self.deviation.pk], "_apply": "1"})
        self.assertEqual(response.status_code, 200)
        self.deviation.refresh_from_db()
        self.assertEqual(self.deviation.status, S.OPEN)
        # Branch chosen: applied to that branch only.
        response = client.post(url, {"pk": [self.deviation.pk], "_apply": "1", "target": "branch",
                                     "branch": str(branch.pk)})
        self.assertEqual(response.status_code, 302)
        self.deviation.refresh_from_db()
        self.assertEqual((self.deviation.status, self.deviation.branch_id), (S.APPLIED_PENDING, branch.pk))
        self.iface.refresh_from_db()
        self.assertEqual(self.iface.mtu, 1500)  # main untouched
