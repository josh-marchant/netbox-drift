"""
Sources of truth: which data source's observations may raise deviations for each data area (netbox_drift.domains).

For an observation from source S in area A about object X (a device or VM, or the device a port belongs to):
- no choice for A: S is in charge (behaviour before sources of truth existed);
- S is A's primary: in charge;
- S is A's fallback: in charge only while the primary has no recent data for X (X not in the primary's latest
  completed snapshot, or that snapshot is older than OWNERSHIP_STALE_DAYS);
- any other source: not in charge. Its observations are still stored and matched, but raise no deviations.
"""
import datetime

from django.contrib.contenttypes.models import ContentType
from django.utils import timezone

from .. import domains
from ..constants import OWNERSHIP_STALE_DAYS


class Ownership:
    def __init__(self, source):
        from ..models import SourceOfTruth

        self.source = source
        self.rules = {r.area: r for r in SourceOfTruth.objects.select_related("primary", "fallback")
                      if r.primary_id}
        self._recent = {}

    def area(self, obs_type, data=None):
        return domains.area_for(self.source, obs_type, data) if self.rules else None

    def in_charge(self, area, root, source_id=None):
        """(True, "") when the source may raise deviations for this area and object, else (False, reason)."""
        source_id = self.source.pk if source_id is None else source_id
        rule = self.rules.get(area) if area else None
        if rule is None or rule.primary_id == source_id:
            return True, ""
        label = domains.AREA_LABELS.get(area, area)
        if rule.fallback_id == source_id:
            if not self.has_recent(rule.primary_id, root):
                return True, ""
            return False, f"{rule.primary} is the source of truth for {label.lower()} and has recent data for it."
        return False, f"{rule.primary} is the source of truth for {label.lower()}."

    def has_recent(self, source_id, root):
        """Whether the source's latest completed snapshot (recent enough) matched this device/VM."""
        from ..models import Observation, Snapshot

        if root is None or root.pk is None:
            return False
        ct = ContentType.objects.get_for_model(root)
        key = (source_id, ct.pk)
        if key not in self._recent:
            cutoff = timezone.now() - datetime.timedelta(days=OWNERSHIP_STALE_DAYS)
            snapshot = (Snapshot.objects.filter(data_source_id=source_id, status="completed", purpose="full",
                                                started__gte=cutoff)
                        .order_by("-started").values_list("pk", flat=True).first())
            self._recent[key] = set(Observation.objects.filter(in_snapshot_id=snapshot, matched_type=ct)
                                    .values_list("matched_id", flat=True)) if snapshot else set()
        return root.pk in self._recent[key]
