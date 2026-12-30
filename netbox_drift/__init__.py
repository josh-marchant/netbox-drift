"""netbox-drift: compare observed network state with NetBox and review the differences."""
from netbox.plugins import PluginConfig

__version__ = "2.0.0"


class DriftConfig(PluginConfig):
    name = "netbox_drift"
    verbose_name = "Drift"
    description = "Detects drift between the network and NetBox, alerts on it and applies approved fixes"
    version = __version__
    author = "josh-marchant"
    base_url = "drift"
    min_version = "4.5.5"
    queues = ["collect"]  # becomes the "netbox_drift.collect" RQ queue; see constants.COLLECT_QUEUE
    graphql_schema = "graphql.schema.schema"
    required_settings = []
    default_settings = {
        # Key-encryption keys for locally stored secrets. Either a mapping {version: base64 key} with
        # "kek_current", or the environment variable / file below in the form "2=<key>,1=<key>" (first is current).
        "kek": {},
        "kek_current": None,
        "kek_env": "DRIFT_KEK",
        "kek_file": None,
        # Azure Key Vault. Authentication uses azure-identity's DefaultAzureCredential (managed identity, or a
        # service principal from AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_CERTIFICATE_PATH).
        "azure_vault_url_template": "https://{vault}.vault.azure.net",
        "azure_keywrap_key_id": None,
        # 1Password service account (read access only): an environment variable, or a file such as a Docker secret.
        "onepassword_token_env": "OP_SERVICE_ACCOUNT_TOKEN",
        "onepassword_token_file": None,
        # Optional in-memory secret cache inside the collector worker (seconds; 0 disables).
        "vault_cache_seconds": 0,
        # Detection behaviour.
        "missing_grace_snapshots": 2,
        "missing_excluded_statuses": ["planned", "staged", "offline", "decommissioning", "inventory"],
        "hostname_regex": r"^(?P<name>[^.]+)",
        "flap_threshold": 3,
        "flap_window_hours": 24,
        "retention_days": 30,
        "deviation_retention_days": 90,
        # Data a source hasn't reported for this long no longer outweighs another source's.
        "source_stale_days": 7,
        # Undocumented VMs that are powered off and whose name matches one of these regular expressions (anywhere in
        # the name, any case) are not reported: VMs renamed for decommissioning that are still in vCenter.
        "ignored_vm_name_patterns": [r"^\[DECOM\]"],
        # Report a link that negotiated a lower speed than NetBox documents (e.g. 100 Mbps on a 1 Gbps port).
        "report_lower_speed": False,
        # Remediation.
        "bulk_apply_limit": 200,
        "background_apply_threshold": 25,
        # Alerting.
        "immediate_throttle_minutes": 5,
        "immediate_item_cap": 50,
        # No alert emails about a device or VM until this long after Drift first collects it (0 = no quiet period).
        "new_object_quiet_hours": 24,
        "public_url": "",
        # Ingestion.
        "ingest_max_bytes": 10 * 1024 * 1024,
        "ingest_batch_max": 5000,
        "ingest_rate_per_minute": 60,
        "ingest_require_https": True,
        # Collector platform mapping: platform slug regex -> driver. Drivers: napalm:<driver>, netmiko:<device_type>.
        "driver_map": {
            r"^(cisco[-_]?)?ios(-?xe)?$": "napalm:ios",
            r"^dell[-_]?os[-_]?6": "netmiko:dell_os6",
            r"^dell[-_]?os[-_]?10": "netmiko:dell_os10",
        },
        "collector_concurrency": 20,
        "collector_timeout": 60,
        # SSH session log: connections, commands and (masked) responses of the device collector.
        "ssh_log_enabled": False,
        "ssh_log_retention_days": 7,
        # Cable types for cables added by fixes when the module only says copper / multimode / single-mode.
        "cable_copper_type": "cat6",
        "cable_multimode_type": "mmf-om4",
        "cable_singlemode_type": "smf-os2",
    }

    def ready(self):
        super().ready()
        from . import branching, events, jobs, signals, widgets  # noqa: F401
        from .secrets.masking import install_record_masking
        from .views import tabs  # noqa: F401

        install_record_masking()
        branching.register()
        events.register()


config = DriftConfig
