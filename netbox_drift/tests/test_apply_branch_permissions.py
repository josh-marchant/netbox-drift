"""Applying to a branch needs netbox-branching's own permissions: view to use one, add to create one."""
from django.urls import reverse
from rest_framework.test import APIClient

from core.models import ObjectType
from dcim.models import Interface
from users.models import ObjectPermission, User

from ..models import Deviation, RemediationRun
from ..remediation.apply import ApplyError, create_run, execute_run, should_background
from .test_branching import BranchingTests as Base


class BranchPermissionTests(Base):
    """Inherits the branch fixtures; the base class's own tests are not repeated."""

    def setUp(self):
        super().setUp()
        self.limited = User.objects.create(username="limited")
        self.grant(["view", "apply"], Deviation)
        self.grant(["view", "change"], Interface)

    def grant(self, actions, model, constraints=None):
        permission = ObjectPermission.objects.create(name=f"{model.__name__} {actions} {constraints}",
                                                     actions=actions, constraints=constraints)
        permission.object_types.add(ObjectType.objects.get_for_model(model))
        permission.users.add(self.limited)
        self.limited = User.objects.get(pk=self.limited.pk)

    def branch(self, name):
        branch = self.Branch(name=name, owner=self.user)
        branch.save(provision=False)
        branch.provision(user=self.user)
        branch.refresh_from_db()
        return branch

    def test_existing_branch_needs_view(self):
        mine, other = self.branch("mine"), self.branch("other")
        self.grant(["view"], self.Branch, {"name": "mine"})
        url = reverse("plugins:netbox_drift:deviation_review")
        self.client.force_login(self.limited)
        page = self.client.get(url, {"pk": self.deviation.pk})
        self.assertContains(page, f'<option value="{mine.pk}"')
        self.assertNotContains(page, f'<option value="{other.pk}"')
        self.assertNotContains(page, 'name="new_branch"')
        for data in ({"branch": other.pk}, {"new_branch": "sneaky"}):
            response = self.client.post(url, {"pk": [self.deviation.pk], "_apply": "1", "target": "branch", **data})
            self.assertEqual(response.status_code, 200)
        api = APIClient()
        api.force_authenticate(self.limited)
        apply = reverse("plugins-api:netbox_drift-api:deviation-apply", args=[self.deviation.pk])
        for data in ({"branch_id": other.pk}, {"branch_name": "sneaky"}):
            response = api.post(apply, {"target": "branch", **data}, format="json")
            self.assertEqual(response.status_code, 400, response.data)
        self.assertFalse(RemediationRun.objects.exists())
        self.assertFalse(self.Branch.objects.filter(name="sneaky").exists())
        run = create_run(self.limited, [self.deviation], target="branch", branch_id=mine.pk)
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)

    def test_permissions_are_checked_again_when_the_run_starts(self):
        branch = self.branch("mine")
        self.grant(["view", "add"], self.Branch)
        existing = create_run(self.limited, [self.deviation], target="branch", branch_id=branch.pk)
        new = create_run(self.limited, [self.deviation], target="branch", branch_name="later")
        ObjectPermission.objects.filter(object_types=ObjectType.objects.get_for_model(self.Branch)).delete()
        for run in (existing, new):
            execute_run(run)
            self.assertEqual(run.status, "failed")
            self.assertIn("branch", run.error)
        self.assertFalse(self.Branch.objects.filter(name="later").exists())

    def test_new_branch_must_meet_constraints(self):
        self.grant(["view", "add"], self.Branch, {"name__startswith": "drift-"})
        run = create_run(self.limited, [self.deviation], target="branch", branch_name="other")
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertFalse(self.Branch.objects.filter(name="other").exists())
        run = create_run(self.limited, [self.deviation], target="branch", branch_name="drift-1")
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)

    def test_dry_run_does_not_create_the_branch(self):
        run = create_run(self.user, [self.deviation], target="branch", branch_name="preview", dry_run=True)
        self.assertFalse(should_background(run))
        execute_run(run)
        self.assertEqual(run.status, "dry_run", run.error)
        self.assertEqual(run.results[str(self.deviation.pk)]["after"]["mtu"], 9000)
        self.assertFalse(self.Branch.objects.filter(name="preview").exists())
        self.iface.refresh_from_db()
        self.assertEqual(self.iface.mtu, 1500)
        with self.assertRaises(ApplyError):
            create_run(self.limited, [self.deviation], target="branch", branch_name="preview", dry_run=True)


for name in [n for n in dir(Base) if n.startswith("test_")]:
    setattr(BranchPermissionTests, name, None)
del Base  # so the runner doesn't collect it here again
