# Changelog

## Unreleased

- **1Password:** credentials can be read from a 1Password vault item or Environment through a service account, picked
  from lists on the form. Read only. The username can come from 1Password too. Needs the new `onepassword` extra.
- SSH private keys in PKCS#8 format ("BEGIN PRIVATE KEY") now work.
- Fixed: SSH private key credentials never logged in to network devices, over NAPALM (Cisco, Juniper) or
  Netmiko (Dell).
- Fixed: the Junos driver also tried SSH keys from the worker's own `~/.ssh`, and a refused Junos login did not move on
  to the next assigned credential.
- Fixed: devices collected with the NX-OS, IOS-XR, EOS and Junos drivers were reported as platform `cisco_ios`, which
  raised false platform mismatches whose fix could set the wrong platform. The platform and the config format now follow
  the driver, and match NetBox platforms named with or without the vendor ("Juniper Junos" or "junos"). Cisco IOS
  commands and config parsing are no longer used on platforms that don't have them.
- **Removed:** the HashiCorp Vault and AWS Secrets Manager credential backends, their settings (`hashicorp_*`,
  `aws_region`) and the `aws` extra. Move any credential that uses them to another backend before upgrading.

## 1.0.0 (2026-11-23)

First release, covering delivery phases 1 to 3 of the design plan (v1.0) and most of phases 4 and 5.

- Data model: data sources, site mappings, credentials and assignments, snapshots, observations, checks, compliance
  rules, deviations and events, suppressions, alert rules and recipients, notification log, email settings,
  remediation runs, drift settings.
- Credential store: AES-256-GCM envelope encryption with versioned KEK and rotation command; Azure Key Vault
  reference and key-wrap; HashiCorp Vault and AWS Secrets Manager references.
- Built-in collectors: Cisco IOS/IOS-XE (NAPALM), Dell OS6 and OS10 (Netmiko + plugin parsers), SNMP fallback,
  VMware vCenter, Cisco Meraki; dedicated `netbox_drift.collect` queue; schedules; Run now / Test connection.
- External ingestion API: single-shot (gzip) and chunked, idempotent, rate-limited, per-source tokens; JSON Schema 1.0.
- Detection: devices, modules, inventory, interfaces, VLANs, LAGs, IPs, prefixes, MACs, cabling (LLDP/CDP), services,
  virtualisation, config compliance, data quality rules; identity matching; multi-source priority.
- Lifecycle: idempotent fingerprints, auto-resolve, grace periods for missing, suppressions, instance-only dismissal,
  stale protection, flap detection, retention pruning.
- Remediation: review and apply (single and bulk), dry run, pre-flight permission and stale checks, one transaction
  per run, change log attribution, netbox-branching targets with merge tracking.
- Alerting: immediate (throttle, item cap, quiet hours, escalation) and digest email, contact-role routing, retries,
  NetBox event types.
- UI: deviation list and detail, review page, drift tabs, overview, dashboard widgets, snapshot and config diffs.
- REST API with actions, GraphQL, Prometheus metrics.

Not included: 1Password backend and the future built-in collectors (Proxmox, Hyper-V, public cloud, Mist, Aruba,
Catalyst Center, CloudVision, FortiManager, Panorama, Oxidized/RANCID), which use the ingestion API until built;
BGP-peer checks against a routing plugin.
