"""
Deviation events exposed to NetBox Event Rules (webhooks, scripts, in-app notifications).

Events are queued while a job runs and flushed into NetBox's events pipeline at the end, without creating change
log entries for the plugin's own bookkeeping.
"""
import contextvars
import logging
import uuid

DETECTED = "netbox_drift.deviation_detected"
REOPENED = "netbox_drift.deviation_reopened"
RESOLVED = "netbox_drift.deviation_resolved"
APPLIED = "netbox_drift.deviation_applied"
ACKNOWLEDGED = "netbox_drift.deviation_acknowledged"

logger = logging.getLogger("netbox_drift.events")
_queue = contextvars.ContextVar("netbox_drift_event_queue", default=None)


def register():
    from netbox.events import EVENT_TYPE_KIND_DANGER, EVENT_TYPE_KIND_INFO, EVENT_TYPE_KIND_SUCCESS, \
        EVENT_TYPE_KIND_WARNING, EventType
    from netbox.registry import registry

    for name, text, kind in (
        (DETECTED, "Drift deviation detected", EVENT_TYPE_KIND_WARNING),
        (REOPENED, "Drift deviation reopened", EVENT_TYPE_KIND_DANGER),
        (RESOLVED, "Drift deviation resolved", EVENT_TYPE_KIND_SUCCESS),
        (APPLIED, "Drift fix applied", EVENT_TYPE_KIND_SUCCESS),
        (ACKNOWLEDGED, "Drift deviation acknowledged", EVENT_TYPE_KIND_INFO),
    ):
        if name not in registry["event_types"]:
            EventType(name, text, kind).register()


class collecting:
    """Collect events raised inside the block and flush them once at the end."""

    def __init__(self, user=None):
        self.user = user

    def __enter__(self):
        self.token = _queue.set([])
        return self

    def __exit__(self, exc_type, exc, tb):
        events = _queue.get() or []
        _queue.reset(self.token)
        if events and exc_type is None:
            flush(events, self.user)
        return False


def queue(deviation, event_type):
    pending = _queue.get()
    if pending is None:
        flush([(deviation, event_type)], None)
    else:
        pending.append((deviation, event_type))


def _fake_request(user):
    from django.contrib.auth.models import AnonymousUser
    from utilities.request import NetBoxFakeRequest

    return NetBoxFakeRequest({
        "META": {},
        "COOKIES": {},
        "POST": {},
        "GET": {},
        "FILES": {},
        "user": user or AnonymousUser(),
        "path": "",
        "id": uuid.uuid4(),
    })


def flush(events, user=None):
    try:
        from extras.events import enqueue_event, flush_events
    except ImportError:  # pragma: no cover
        return
    try:
        request = _fake_request(user)
        batch = {}
        for deviation, event_type in events:
            enqueue_event(batch, deviation, request, event_type)
            # enqueue_event de-duplicates by object; keep each distinct event type.
            key = f"netbox_drift.deviation:{deviation.pk}"
            if key in batch:
                batch[f"{key}:{event_type}"] = batch.pop(key)
        if batch:
            flush_events(list(batch.values()))
    except Exception:  # events must never break detection
        logger.exception("Failed to flush drift events")
