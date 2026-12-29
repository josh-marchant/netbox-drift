"""Keeps secret values out of logs, job output, deviations and error messages."""
import logging
import re
import threading

_local = threading.local()

# Patterns that look like secrets even when we do not know the value. "1Password" is a product name, not a label.
_PATTERNS = [
    (re.compile(r"\bops_[A-Za-z0-9_-]{20,}"), "[redacted]"),  # 1Password service account
    (re.compile(r"(?i)(?<!\b1)(password|passwd|secret|community|api[_-]?key|token|authorization)(\s*[=:]\s*|\s+)(\S+)"),
     r"\1\2[redacted]"),
    (re.compile(r"(?i)(bearer|token)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [redacted]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[redacted private key]"),
]


def _active():
    if not hasattr(_local, "values"):
        _local.values = set()
    return _local.values


def register_secret(*values):
    for value in values:
        if isinstance(value, str) and len(value) >= 3:
            _active().add(value)


def forget_secrets():
    _active().clear()


class secret_scope:
    """Context manager: secrets registered inside are masked, then forgotten on exit."""

    def __init__(self, values=None):
        self.values = [v for v in (values or {}).values() if isinstance(v, str)] if isinstance(values, dict) else \
            list(values or [])

    def __enter__(self):
        self.previous = set(_active())
        register_secret(*self.values)
        return self

    def __exit__(self, *exc):
        _local.values = self.previous
        return False


def sanitise(text):
    text = "" if text is None else str(text)
    for value in sorted(_active(), key=len, reverse=True):
        text = text.replace(value, "[redacted]")
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def mask_record(record):
    """Mask a log record in place: its message, and the text of its traceback and stack."""
    try:
        message = record.getMessage()
    except Exception:
        return record
    cleaned = sanitise(message)
    if cleaned != message:
        record.msg, record.args = cleaned, ()
    if record.exc_info and record.exc_info[0] is not None:
        text = _formatter.formatException(record.exc_info)
        cleaned = sanitise(text)
        if cleaned != text:
            # Formatters print exc_text; without exc_info none of them can format the original exception again.
            record.exc_text, record.exc_info = cleaned, None
    elif record.exc_text:
        record.exc_text = sanitise(record.exc_text)
    if record.stack_info:
        record.stack_info = sanitise(record.stack_info)
    return record


_formatter = logging.Formatter()


class SecretMaskingFilter(logging.Filter):
    def filter(self, record):
        mask_record(record)
        return True


# Libraries the collectors and vault backends use. Other apps may use them too, so outside a secret_scope their records
# are left alone (except in the job worker, see install_log_filter).
LIBRARY_LOGGERS = ("netmiko", "napalm", "ncclient", "paramiko", "pysnmp", "meraki", "pyVmomi", "azure", "urllib3")


def _within(name, parents):
    return any(name == parent or name.startswith(f"{parent}.") for parent in parents)


def install_record_masking():
    """
    Mask log records as they are created. A filter on a logger isn't applied to records of its child loggers, so
    filtering "netbox_drift" would miss "netbox_drift.collectors.dns"; a record factory sees them all, whatever handlers
    are configured. Only Drift's own records, and the libraries' while this thread holds secrets, are touched.
    """
    previous = logging.getLogRecordFactory()
    if getattr(previous, "_drift_masking", False):
        return

    def factory(*args, **kwargs):
        record = previous(*args, **kwargs)
        name = str(record.name or "")
        if _within(name, ("netbox_drift",)) or (_active() and _within(name, LIBRARY_LOGGERS)):
            mask_record(record)
        return record

    factory._drift_masking = True
    logging.setLogRecordFactory(factory)


_installed = False


def install_log_filter():
    """In a job worker: also mask what reaches the job, worker and root logs."""
    global _installed
    install_record_masking()
    if _installed:
        return
    log_filter = SecretMaskingFilter()
    for name in ("netbox_drift", "netbox.jobs", *LIBRARY_LOGGERS, "rq.worker"):
        logging.getLogger(name).addFilter(log_filter)
    for handler in logging.getLogger().handlers:
        handler.addFilter(log_filter)
    _installed = True
