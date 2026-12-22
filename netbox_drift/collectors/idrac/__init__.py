"""Dell iDRAC 9 collector: server hardware, NIC ports and cabling over Redfish, with SNMP as the fallback."""
from .collector import IdracCollector

__all__ = ("IdracCollector",)
