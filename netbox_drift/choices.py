from utilities.choices import ChoiceSet

# Meraki product types (the dashboard's productType) a Meraki data source maps to a NetBox device role.
MERAKI_PRODUCT_TYPES = ("switch", "appliance", "wireless", "camera", "sensor", "cellularGateway")


class DataSourceTypeChoices(ChoiceSet):
    DEVICES = "devices"
    VCENTER = "vcenter"
    MERAKI = "meraki"
    IDRAC = "idrac"
    AZURE = "azure"
    ADDRESSES = "addresses"
    EXTERNAL = "external"

    CHOICES = [
        (DEVICES, "Network devices", "blue"),
        (VCENTER, "VMware vCenter", "purple"),
        (MERAKI, "Cisco Meraki", "green"),
        (IDRAC, "Dell iDRAC", "orange"),
        (AZURE, "Microsoft Azure", "cyan"),
        (ADDRESSES, "IP addresses", "teal"),
        (EXTERNAL, "External API", "gray"),
    ]

    BUILT_IN = (DEVICES, VCENTER, MERAKI, IDRAC, AZURE, ADDRESSES)
    # Types that log in with one account set on the data source itself. Network devices and iDRACs use credential
    # assignments. Azure's is optional: without one, NetBox's own Azure identity is used.
    ACCOUNT_CREDENTIAL = (VCENTER, MERAKI, AZURE)
    # Types that report VMs in clusters: they answer for the clusters they collect, and can have VM relation rules.
    VIRTUALISATION = (VCENTER, AZURE)
    # Types whose targets are NetBox devices (targets filter, concurrency, login timeout, credential assignments).
    TARGETED = (DEVICES, IDRAC)
    # Types whose targets are NetBox prefixes or IP ranges (engine/prefix_scope.py).
    PREFIX_TARGETED = (ADDRESSES,)


class RelationFieldChoices(ChoiceSet):
    """What a VM relation rule sets on a VM."""

    SITE = "site"
    TENANT = "tenant"
    ROLE = "role"
    PLATFORM = "platform"

    CHOICES = [(SITE, "Site", "blue"), (TENANT, "Tenant", "purple"), (ROLE, "Role", "teal"),
               (PLATFORM, "Platform", "orange")]


class RelationMatchChoices(ChoiceSet):
    """What a VM relation rule's pattern is matched against. Azure's resource group is the VM's folder."""

    CLUSTER = "cluster"
    VM_NAME = "vm_name"
    FOLDER = "folder"
    RESOURCE_POOL = "resource_pool"
    GUEST_OS = "guest_os"

    CHOICES = [(CLUSTER, "Cluster name"), (VM_NAME, "VM name"), (FOLDER, "VM folder or resource group"),
               (RESOURCE_POOL, "Resource pool"), (GUEST_OS, "Guest OS")]


class ScheduleTypeChoices(ChoiceSet):
    MANUAL = "manual"
    INTERVAL = "interval"
    CRON = "cron"

    CHOICES = [(MANUAL, "Manual only"), (INTERVAL, "Every N minutes"), (CRON, "Cron expression")]


class CredentialTypeChoices(ChoiceSet):
    SSH_PASSWORD = "ssh_password"
    SSH_KEY = "ssh_key"
    SNMP_V2C = "snmp_v2c"
    SNMP_V3 = "snmp_v3"
    MERAKI = "meraki_api_key"
    VCENTER = "vcenter"
    HTTP_BASIC = "http_basic"
    API_TOKEN = "api_token"
    AZURE = "azure_sp"

    CHOICES = [
        (SSH_PASSWORD, "SSH password"),
        (SSH_KEY, "SSH private key"),
        (SNMP_V2C, "SNMPv2c community"),
        (SNMP_V3, "SNMPv3 auth/priv"),
        (MERAKI, "Meraki API key"),
        (VCENTER, "vCenter account"),
        (HTTP_BASIC, "HTTP basic"),
        (API_TOKEN, "API token"),
        (AZURE, "Azure service principal"),
    ]

    # Secret fields accepted per credential type. Every secret is write-only.
    SECRET_FIELDS = {
        SSH_PASSWORD: ("password", "enable_secret"),
        SSH_KEY: ("private_key", "key_passphrase", "enable_secret"),
        SNMP_V2C: ("community",),
        SNMP_V3: ("auth_key", "priv_key"),
        MERAKI: ("api_key",),
        VCENTER: ("password",),
        HTTP_BASIC: ("password",),
        API_TOKEN: ("api_key",),
        AZURE: ("password",),
    }
    NEEDS_USERNAME = (SSH_PASSWORD, SSH_KEY, SNMP_V3, VCENTER, HTTP_BASIC, AZURE)
    ALL_SECRET_FIELDS = ("password", "enable_secret", "private_key", "key_passphrase", "community", "auth_key",
                         "priv_key", "api_key")
    # The types each data source type can use, devices can be given by assignment, and a mail server login can come from.
    # Pickers offer only these (filtersets.CredentialFilterSet), and the models refuse any other.
    FOR_SOURCE = {DataSourceTypeChoices.VCENTER: (VCENTER, HTTP_BASIC),
                  DataSourceTypeChoices.MERAKI: (MERAKI, API_TOKEN),
                  DataSourceTypeChoices.AZURE: (AZURE,),
                  DataSourceTypeChoices.DEVICES: (SSH_PASSWORD, SSH_KEY, SNMP_V2C, SNMP_V3),
                  DataSourceTypeChoices.IDRAC: (HTTP_BASIC, SNMP_V2C, SNMP_V3)}
    FOR_DEVICES = (SSH_PASSWORD, SSH_KEY, SNMP_V2C, SNMP_V3, HTTP_BASIC)
    FOR_EMAIL = (HTTP_BASIC, API_TOKEN)
    # What the service itself calls a field, where that isn't what NetBox calls it.
    OWN_LABELS = {AZURE: {"username": "Application (client) ID", "password": "Client secret value"}}

    @classmethod
    def names(cls, types):
        """'vCenter account or HTTP basic', for a message."""
        labels = dict(cls.CHOICES)
        return " or ".join(str(labels[t]) for t in types)

    @classmethod
    def own_label(cls, credential_type, field, default):
        return cls.OWN_LABELS.get(credential_type, {}).get(field, default)


class SecretBackendChoices(ChoiceSet):
    LOCAL = "local"
    AZURE_REFERENCE = "azure_reference"
    AZURE_KEYWRAP = "azure_keywrap"
    ONEPASSWORD_ITEM = "onepassword_item"
    ONEPASSWORD_ENVIRONMENT = "onepassword_env"

    CHOICES = [
        (LOCAL, "Local encrypted (NetBox database)", "blue"),
        (AZURE_REFERENCE, "Azure Key Vault reference", "purple"),
        (AZURE_KEYWRAP, "Azure Key Vault key-wrap", "indigo"),
        (ONEPASSWORD_ITEM, "1Password item", "cyan"),
        (ONEPASSWORD_ENVIRONMENT, "1Password Environment", "teal"),
    ]

    REFERENCE = (AZURE_REFERENCE, ONEPASSWORD_ITEM, ONEPASSWORD_ENVIRONMENT)
    READ_ONLY = (ONEPASSWORD_ITEM, ONEPASSWORD_ENVIRONMENT)  # references NetBox never writes to
    STORED = (LOCAL, AZURE_KEYWRAP)


class AssignmentScopeChoices(ChoiceSet):
    DEVICE = "dcim.device"
    VIRTUAL_CHASSIS = "dcim.virtualchassis"
    TAG = "extras.tag"
    PLATFORM = "dcim.platform"
    ROLE = "dcim.devicerole"
    SITE = "dcim.site"
    REGION = "dcim.region"

    CHOICES = [
        (DEVICE, "Device"),
        (VIRTUAL_CHASSIS, "Virtual chassis"),
        (TAG, "Tag"),
        (PLATFORM, "Platform"),
        (ROLE, "Device role"),
        (SITE, "Site"),
        (REGION, "Region"),
    ]

    # Not an object type: every device matching a NetBox device filter (CredentialAssignment.device_filter).
    DEVICE_FILTER = "filter"

    # Lower is more specific. A device filter usually combines conditions (role Server and manufacturer Dell), so it
    # ranks before a single platform, role, site or region.
    SPECIFICITY = {DEVICE: 0, VIRTUAL_CHASSIS: 1, TAG: 2, DEVICE_FILTER: 3, PLATFORM: 4, ROLE: 5, SITE: 6, REGION: 7}


class SnapshotPurposeChoices(ChoiceSet):
    """Full runs cover a source's whole scope; one-object runs (Collect now) collect one device or VM and are never
    complete. The stored value stays "onboarding" for existing snapshots."""
    FULL = "full"
    ONBOARDING = "onboarding"

    CHOICES = [
        (FULL, "Full run", "blue"),
        (ONBOARDING, "One object", "purple"),
    ]


class SnapshotStatusChoices(ChoiceSet):
    OPEN = "open"
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"
    ABORTED = "aborted"

    CHOICES = [
        (OPEN, "Open (receiving)", "cyan"),
        (QUEUED, "Queued", "blue"),
        (PROCESSING, "Processing", "indigo"),
        (COMPLETED, "Completed", "green"),
        (FAILED, "Failed", "red"),
        (ABORTED, "Aborted", "gray"),
    ]


class ObservationTypeChoices(ChoiceSet):
    DEVICE = "device"
    MODULE = "module"
    INVENTORY_ITEM = "inventory_item"
    INTERFACE = "interface"
    IP_ADDRESS = "ip_address"
    MAC_ADDRESS = "mac_address"
    VLAN = "vlan"
    PREFIX = "prefix"
    WIRELESS_LAN = "wireless_lan"
    NEIGHBOR = "neighbor"
    ARP_ENTRY = "arp_entry"
    DNS_RECORD = "dns_record"
    SCAN_HOST = "scan_host"
    CLUSTER = "cluster"
    VIRTUAL_MACHINE = "virtual_machine"
    VM_INTERFACE = "vm_interface"
    VIRTUAL_DISK = "virtual_disk"
    SERVICE = "service"
    CONFIG = "config"

    CHOICES = [
        (DEVICE, "Device"),
        (MODULE, "Module"),
        (INVENTORY_ITEM, "Inventory item"),
        (INTERFACE, "Interface"),
        (IP_ADDRESS, "IP address"),
        (MAC_ADDRESS, "MAC address"),
        (VLAN, "VLAN"),
        (PREFIX, "Prefix"),
        (WIRELESS_LAN, "Wireless LAN"),
        (NEIGHBOR, "Neighbour"),
        (ARP_ENTRY, "ARP entry"),
        (DNS_RECORD, "DNS record"),
        (SCAN_HOST, "Scanned host"),
        (CLUSTER, "Cluster"),
        (VIRTUAL_MACHINE, "Virtual machine"),
        (VM_INTERFACE, "VM interface"),
        (VIRTUAL_DISK, "Virtual disk"),
        (SERVICE, "Service"),
        (CONFIG, "Configuration"),
    ]

    # Parents must be processed before children.
    ORDER = (CLUSTER, DEVICE, VIRTUAL_MACHINE, MODULE, INVENTORY_ITEM, INTERFACE, VM_INTERFACE, VIRTUAL_DISK,
             MAC_ADDRESS, VLAN, PREFIX, WIRELESS_LAN, IP_ADDRESS, ARP_ENTRY, DNS_RECORD, SCAN_HOST, NEIGHBOR, SERVICE, CONFIG)


class DeviationKindChoices(ChoiceSet):
    UNDOCUMENTED = "undocumented"
    MISSING = "missing"
    MISMATCH = "mismatch"
    RELATIONSHIP = "relationship"
    COMPLIANCE = "compliance"
    CONFIG = "config"

    CHOICES = [
        (UNDOCUMENTED, "Undocumented", "orange"),
        (MISSING, "Missing", "red"),
        (MISMATCH, "Mismatch", "yellow"),
        (RELATIONSHIP, "Relationship", "purple"),
        (COMPLIANCE, "Compliance", "blue"),
        (CONFIG, "Config", "cyan"),
    ]


class DeviationStatusChoices(ChoiceSet):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    APPLIED = "applied"
    APPLIED_PENDING = "applied_pending"
    RESOLVED = "resolved"
    DISMISSED = "dismissed"
    SUPPRESSED = "suppressed"
    STALE = "stale"

    CHOICES = [
        (OPEN, "Open", "red"),
        (ACKNOWLEDGED, "Acknowledged", "orange"),
        (APPLIED, "Applied", "teal"),
        (APPLIED_PENDING, "Applied (pending merge)", "cyan"),
        (RESOLVED, "Resolved", "green"),
        (DISMISSED, "Dismissed", "gray"),
        (SUPPRESSED, "Suppressed", "gray"),
        (STALE, "Stale", "yellow"),
    ]

    # Statuses that are still "live" and can be re-detected, resolved or alerted on.
    ACTIVE = (OPEN, ACKNOWLEDGED, APPLIED, APPLIED_PENDING, STALE, SUPPRESSED)
    UNHANDLED = (OPEN, STALE)
    OUTSTANDING = (OPEN, ACKNOWLEDGED, STALE)  # issues still to deal with: the deviations list default
    FIXED = (APPLIED, APPLIED_PENDING, RESOLVED)  # fixed by Drift or separately
    CLOSED = (RESOLVED, DISMISSED)


class SeverityChoices(ChoiceSet):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    CHOICES = [
        (INFO, "Info", "gray"),
        (LOW, "Low", "blue"),
        (MEDIUM, "Medium", "yellow"),
        (HIGH, "High", "orange"),
        (CRITICAL, "Critical", "red"),
    ]

    RANK = {INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4}


class DeviationEventChoices(ChoiceSet):
    DETECTED = "detected"
    RESEEN = "reseen"
    ACKNOWLEDGED = "acknowledged"
    ASSIGNED = "assigned"
    COMMENT = "comment"
    APPLIED = "applied"
    APPLIED_PENDING = "applied_pending"
    MERGED = "merged"
    DISMISSED = "dismissed"
    SUPPRESSED = "suppressed"
    UNSUPPRESSED = "unsuppressed"
    RESOLVED = "resolved"
    REOPENED = "reopened"
    STALE = "stale"
    SEVERITY_RAISED = "severity_raised"
    ESCALATED = "escalated"
    FLAPPING = "flapping"

    CHOICES = [
        (DETECTED, "Detected", "red"),
        (RESEEN, "Re-seen (values changed)", "orange"),
        (ACKNOWLEDGED, "Acknowledged", "orange"),
        (ASSIGNED, "Assigned", "blue"),
        (COMMENT, "Comment", "gray"),
        (APPLIED, "Applied", "teal"),
        (APPLIED_PENDING, "Applied to branch", "cyan"),
        (MERGED, "Branch merged", "teal"),
        (DISMISSED, "Dismissed", "gray"),
        (SUPPRESSED, "Suppressed", "gray"),
        (UNSUPPRESSED, "Suppression ended", "orange"),
        (RESOLVED, "Auto-resolved", "green"),
        (REOPENED, "Reopened", "red"),
        (STALE, "Marked stale", "yellow"),
        (SEVERITY_RAISED, "Severity raised", "red"),
        (ESCALATED, "Escalated", "red"),
        (FLAPPING, "Flapping", "purple"),
    ]


class ComparatorChoices(ChoiceSet):
    EXACT = "exact"
    IEXACT = "iexact"
    INTERFACE = "interface_name"
    HOSTNAME = "hostname"
    DNS_NAME = "dns_name"
    NUMERIC = "numeric"
    SET = "set"
    VERSION = "version"
    VERSION_IN = "version_in"
    MAC = "mac"
    IP = "ip"

    CHOICES = [
        (EXACT, "Exact"),
        (IEXACT, "Case-insensitive"),
        (INTERFACE, "Normalised interface name"),
        (HOSTNAME, "Normalised hostname"),
        (DNS_NAME, "DNS name (a short name matches its FQDN)"),
        (NUMERIC, "Numeric with tolerance"),
        (SET, "Set (order-insensitive)"),
        (VERSION, "Semantic version"),
        (VERSION_IN, "Version contained in text"),
        (MAC, "MAC address"),
        (IP, "IP address"),
    ]


class ComplianceConditionChoices(ChoiceSet):
    FILTER = "filter"
    LIBRARY = "library"

    CHOICES = [(FILTER, "Filter set (matching objects are violations)"), (LIBRARY, "Rule library")]


class AlertModeChoices(ChoiceSet):
    IMMEDIATE = "immediate"
    DIGEST = "digest"

    CHOICES = [(IMMEDIATE, "Immediate", "red"), (DIGEST, "Digest", "blue")]


class AlertTriggerChoices(ChoiceSet):
    NEW = "new"
    REOPENED = "reopened"
    SEVERITY_RAISED = "severity_raised"
    ESCALATION = "escalation"
    RESOLVED = "resolved"

    CHOICES = [
        (NEW, "New deviation"),
        (REOPENED, "Reopened"),
        (SEVERITY_RAISED, "Severity raised"),
        (ESCALATION, "Still open (escalation)"),
        (RESOLVED, "Resolved"),
    ]

    EVENT_MAP = {
        NEW: "detected",
        REOPENED: "reopened",
        SEVERITY_RAISED: "severity_raised",
        ESCALATION: "escalated",
        RESOLVED: "resolved",
    }


class DigestScheduleChoices(ChoiceSet):
    HOURLY = "hourly"
    DAILY = "daily"
    WEEKDAYS = "weekdays"
    WEEKLY = "weekly"
    CRON = "cron"

    CHOICES = [
        (HOURLY, "Hourly"),
        (DAILY, "Daily"),
        (WEEKDAYS, "Weekdays (Monday to Friday)"),
        (WEEKLY, "Weekly"),
        (CRON, "Custom (cron)"),
    ]


class WeekdayChoices(ChoiceSet):
    CHOICES = [(0, "Monday"), (1, "Tuesday"), (2, "Wednesday"), (3, "Thursday"), (4, "Friday"), (5, "Saturday"),
               (6, "Sunday")]


class RecipientTypeChoices(ChoiceSet):
    USER = "user"
    GROUP = "group"
    CONTACT = "contact"
    CONTACT_ROLE = "contact_role"
    EMAIL = "email"

    CHOICES = [
        (USER, "NetBox user"),
        (GROUP, "NetBox group"),
        (CONTACT, "NetBox contact"),
        (CONTACT_ROLE, "Contact role on affected object"),
        (EMAIL, "Email address"),
    ]


class NotificationStatusChoices(ChoiceSet):
    SENT = "sent"
    FAILED = "failed"
    RETRYING = "retrying"
    SKIPPED = "skipped"

    CHOICES = [(SENT, "Sent", "green"), (FAILED, "Failed", "red"), (RETRYING, "Retrying", "orange"),
               (SKIPPED, "Skipped", "gray")]


class NotificationModeChoices(ChoiceSet):
    IMMEDIATE = "immediate"
    DIGEST = "digest"
    TEST = "test"
    CREDENTIAL = "credential"
    SOURCE_HEALTH = "source_health"

    CHOICES = [(IMMEDIATE, "Immediate"), (DIGEST, "Digest"), (TEST, "Test"),
               (CREDENTIAL, "Credential expiry"), (SOURCE_HEALTH, "Data source errors")]


class SystemAlertCategoryChoices(ChoiceSet):
    CREDENTIAL_EXPIRY = "credential_expiry"
    SOURCE_FAILED = "source_failed"
    SOURCE_PARTIAL = "source_partial"
    SOURCE_OVERDUE = "source_overdue"
    SOURCE_REJECTED = "source_rejected"

    CHOICES = [
        (CREDENTIAL_EXPIRY, "Credential due for rotation", "orange"),
        (SOURCE_FAILED, "Collection failed", "red"),
        (SOURCE_PARTIAL, "Target keeps failing", "orange"),
        (SOURCE_OVERDUE, "Overdue / no data", "yellow"),
        (SOURCE_REJECTED, "Data rejected", "red"),
    ]
    SOURCE = (SOURCE_FAILED, SOURCE_PARTIAL, SOURCE_OVERDUE, SOURCE_REJECTED)


class SSHSessionStatusChoices(ChoiceSet):
    SUCCESS = "success"
    AUTH_FAILED = "auth_failed"
    CONNECT_FAILED = "connect_failed"
    ERROR = "error"

    CHOICES = [(SUCCESS, "Success", "green"), (AUTH_FAILED, "Authentication failed", "red"),
               (CONNECT_FAILED, "Connection failed", "orange"), (ERROR, "Error", "red")]


class SSHSessionPurposeChoices(ChoiceSet):
    COLLECTION = "collection"
    TEST = "test"

    CHOICES = [(COLLECTION, "Collection", "blue"), (TEST, "Test connection", "gray")]


class EmailModeChoices(ChoiceSet):
    NETBOX = "netbox"
    CUSTOM = "custom"

    CHOICES = [(NETBOX, "NetBox default email settings"), (CUSTOM, "Custom SMTP")]


class EmailSecurityChoices(ChoiceSet):
    NONE = "none"
    STARTTLS = "starttls"
    TLS = "tls"

    CHOICES = [(NONE, "None"), (STARTTLS, "STARTTLS"), (TLS, "TLS (implicit)")]


class RemediationTargetChoices(ChoiceSet):
    LIVE = "live"
    BRANCH = "branch"

    CHOICES = [(LIVE, "Live data", "red"), (BRANCH, "Branch", "cyan")]


class RemediationStatusChoices(ChoiceSet):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    DRY_RUN = "dry_run"
    FAILED = "failed"

    CHOICES = [
        (PENDING, "Pending", "blue"),
        (RUNNING, "Running", "indigo"),
        (COMPLETED, "Completed", "green"),
        (DRY_RUN, "Dry run", "gray"),
        (FAILED, "Failed (rolled back)", "red"),
    ]


class ProposalActionChoices(ChoiceSet):
    CREATE = "create"
    UPDATE = "update"
    STATUS = "status"
    CONNECT = "connect"

    CHOICES = [(CREATE, "Create"), (UPDATE, "Update"), (STATUS, "Set status"), (CONNECT, "Connect cable")]
