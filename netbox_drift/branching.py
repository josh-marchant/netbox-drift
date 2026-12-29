"""
Optional netbox-branching support (works with or without the plugin installed).

* The plugin's own models (snapshots, deviations, credentials, alert rules...) are exempt from branching: a resolver
  registered with netbox_branching.utilities.register_branching_resolver returns False for them, so the
  BranchAwareRouter always sends their queries to main. Drift tracking is never split across branch copies.
  (Validated against netboxlabs-netbox-branching 1.1.3 with NetBox 4.5.5.)
* Detection always compares against main: jobs run inside deactivate_branch().
* Applying to a branch activates that branch only for the NetBox writes. Deviations move to "Applied (pending
  merge)" and become Applied on merge, or Open again on revert/archive/delete without merge.
"""
from contextlib import contextmanager, nullcontext

from django.apps import apps
from django.core.exceptions import ValidationError
from django.db import transaction

from .constants import APP_LABEL


def enabled():
    return apps.is_installed("netbox_branching")


def resolver(model):
    if model._meta.app_label == APP_LABEL:
        return False
    return None


def active_branch():
    if not enabled():
        return None
    from netbox_branching.contextvars import active_branch as context

    return context.get()


def on_main():
    if not enabled():
        return nullcontext()
    from netbox_branching.utilities import deactivate_branch

    return deactivate_branch()


@contextmanager
def in_branch(branch):
    if branch is None:
        yield
        return
    from netbox_branching.utilities import activate_branch

    with activate_branch(branch):
        yield


class BranchError(Exception):
    """The branch can't be used or created; the message is for the user."""


def list_branches(user):
    """Branches the user may view and write to (only ready ones accept writes)."""
    if not enabled():
        return []
    from netbox_branching.models import Branch

    with on_main():
        return list(Branch.objects.restrict(user, "view").filter(status="ready").order_by("name"))


def can_add_branch(user):
    return enabled() and user is not None and user.has_perm("netbox_branching.add_branch")


def check_branch_permission(user, branch_id=None):
    """
    netbox-branching checks its permissions only in its own views and API, so Drift checks them itself: view_branch on
    an existing branch, add_branch for a new one. Raises BranchError.
    """
    from netbox_branching.models import Branch

    if not branch_id:
        if not can_add_branch(user):
            raise BranchError("You do not have permission to create branches.")
        return
    with on_main():
        if not Branch.objects.restrict(user, "view").filter(pk=branch_id).exists():
            raise BranchError("That branch doesn't exist, or you do not have permission to view the branch.")


def new_branch(name, user):
    """A valid, unsaved branch, once the user may create one."""
    from netbox_branching.models import Branch

    check_branch_permission(user)
    branch = Branch(name=name, owner=user)
    try:
        branch.full_clean()
    except ValidationError as exc:
        raise BranchError(f"Can't create branch '{name}': {' '.join(exc.messages)}")
    return branch


def get_or_create_branch(branch_id=None, name=None, user=None, logger=None):
    """Return a ready branch the user may use, provisioning a new one synchronously if a name is given."""
    from netbox_branching.models import Branch

    if branch_id:
        check_branch_permission(user, branch_id)
        branch = Branch.objects.get(pk=branch_id)
    else:
        branch = new_branch(name, user)
        with transaction.atomic():
            branch.save(provision=False)
            if not Branch.objects.restrict(user, "add").filter(pk=branch.pk).exists():
                raise BranchError(f"Object permission constraints do not allow you to create branch '{name}'.")
        if logger:
            logger.info("Provisioning branch %s", name)
        branch.provision(user=user)
        branch.refresh_from_db()
    if branch.status != "ready":
        raise BranchError(f"Branch '{branch}' is {branch.status}, not ready.")
    return branch


def register():
    if not enabled():
        return
    from netbox_branching import signals
    from netbox_branching.utilities import register_branching_resolver

    register_branching_resolver(resolver)
    signals.post_merge.connect(_on_merge, dispatch_uid=f"{APP_LABEL}.post_merge")
    signals.post_revert.connect(_on_revert, dispatch_uid=f"{APP_LABEL}.post_revert")
    signals.post_deprovision.connect(_on_revert, dispatch_uid=f"{APP_LABEL}.post_deprovision")


def _on_merge(sender, branch, **kwargs):
    from .choices import DeviationEventChoices as E, DeviationStatusChoices as S
    from .engine import identity
    from .models import Deviation

    if branch.pk is None:
        return
    with on_main():
        identity.confirm_branch(branch.pk)
        for deviation in Deviation.objects.filter(status=S.APPLIED_PENDING, branch_id=branch.pk):
            deviation.set_status(S.APPLIED, event=E.MERGED, note=f"Branch '{branch}' merged.")


def _on_revert(sender, branch, **kwargs):
    from .choices import DeviationEventChoices as E, DeviationStatusChoices as S
    from .engine import identity
    from .models import Deviation

    if branch.pk is None:
        # Branch.delete() deprovisions after Django has cleared the pk: the branch can't be told apart from "no
        # branch" (filtering on None would hit every record). The daily sync_branch_states/sync_pending tidy up.
        return
    with on_main():
        identity.drop_branch(branch.pk)
        for deviation in Deviation.objects.filter(status=S.APPLIED_PENDING, branch_id=branch.pk):
            deviation.branch_id, deviation.branch_name = None, ""
            deviation.set_status(S.OPEN, event=E.REOPENED,
                                 note=f"Branch '{branch}' was reverted or removed without merging.")


def sync_branch_states():
    """Safety net for merges/archives that happened while signals were not delivered."""
    from .choices import DeviationEventChoices as E, DeviationStatusChoices as S
    from .models import Deviation

    pending = Deviation.objects.filter(status=S.APPLIED_PENDING)
    if not pending.exists():
        return {}
    if not enabled():
        count = pending.count()
        for deviation in pending:
            deviation.set_status(S.OPEN, event=E.REOPENED, note="netbox-branching is no longer installed.")
        return {"reopened": count}
    from netbox_branching.models import Branch

    merged = reopened = 0
    for deviation in pending:
        branch = Branch.objects.filter(pk=deviation.branch_id).first()
        if branch is not None and branch.status == "merged":
            deviation.set_status(S.APPLIED, event=E.MERGED, note=f"Branch '{branch}' merged.")
            merged += 1
        elif branch is None or branch.status in ("archived", "reverted", "failed"):
            deviation.set_status(S.OPEN, event=E.REOPENED, note="Branch archived, reverted or deleted unmerged.")
            reopened += 1
    return {"merged": merged, "reopened": reopened}
