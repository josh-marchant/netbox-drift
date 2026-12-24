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


class SecretMaskingFilter(logging.Filter):
    def filter(self, record):
        try:
            message = record.getMessage()
        except Exception:
            return True
        cleaned = sanitise(message)
        if cleaned != message:
            record.msg, record.args = cleaned, ()
        return True


_installed = False


def install_log_filter():
    global _installed
    if _installed:
        return
    log_filter = SecretMaskingFilter()
    for name in ("netbox_drift", "netbox.jobs", "netmiko", "napalm", "paramiko", "pysnmp", "meraki", "pyVmomi",
                 "azure", "urllib3", "rq.worker"):
        logging.getLogger(name).addFilter(log_filter)
    for handler in logging.getLogger().handlers:
        handler.addFilter(log_filter)
    _installed = True
