# Credentials

Credentials are the accounts Drift logs in with: switch SSH passwords and keys, SNMP communities, the vCenter account,
iDRAC users, the Meraki API key, and the SMTP password for custom email. Each credential chooses where its secret
lives (the NetBox database, encrypted, or a vault). Secrets are write-only in the UI and API (the UI shows only "set" /
"not set" and a replace control; there is no reveal) and are decrypted only inside the worker, just before connecting.

* [Adding a credential](#adding-a-credential)
* [Where each credential is used](#where-each-credential-is-used)
* [Backends](#backends)
* [Encryption](#encryption)
* [Handling rules](#handling-rules)

## Adding a credential

1. **Drift → Credentials → Add.** Choose the **Type** (table below), enter the username, and the secret fields.
2. Choose the **Backend**: *Local encrypted* stores it in NetBox; the vault backends store only a reference.
3. Optionally set **Rotation due / expires** to get reminder emails before that date.
4. Save. The page shows each secret field as *set* or *not set*, never the value. **Test decryption** (or **Test
   vault access**) confirms it can be read.
![A credential](images/credential-detail.png)

5. For switches and iDRACs, **assign** it (next section). For vCenter, Meraki and Azure, pick it on the data source.

![Credential form](images/credential-edit.png)

![Credentials](images/credential-list.png)

### Types

| Type | Secret fields |
| --- | --- |
| SSH password | password, enable secret |
| SSH private key | private key, key passphrase, enable secret |
| SNMPv2c | community |
| SNMPv3 auth/priv | auth key, privacy key; *Connection*: authentication protocol (MD5, SHA-1, SHA-256), privacy protocol (AES-128, AES-256, DES), port |
| Meraki API key / API token | API key |
| Azure service principal | client secret value, with the *Application (client) ID* in place of a username. The REST API and imports call them `password` and `username` |
| vCenter account / HTTP basic | password; HTTP basic *Connection*: port (for a Dell iDRAC's Redfish API, default 443) |

## Where each credential is used

- **Network devices (SSH, SNMP) and Dell iDRACs (HTTP basic for Redfish, SNMP):** through **Credential
  assignments**. Assign a credential to a device, or to a virtual chassis, tag, platform, role, site or region; the
  collector only ever tries credentials whose assignment covers the device it is logging in to: the most
  specific first (device > virtual chassis > tag > device filter > platform > role > site > region), then
  priority. A device with no assigned credential is never logged in to.
- **Stacks:** a virtual chassis is logged in to once, through its master (or the first member with an address when
  the master has none), so assign the credential to the **virtual chassis**. A credential assigned only to another
  member is never used.
- **vCenter, Meraki and Azure:** the *Credential* field on the data source itself. These collectors ignore assignments.
  An [Azure](azure.md) source without a credential signs in as NetBox's own Azure identity, the one used for Key Vault.

Each picker lists only the types that can be used there, and any other is refused:

| Where | Types |
| --- | --- |
| vCenter source | vCenter account, HTTP basic |
| Meraki source | Meraki API key, API token |
| Azure source | Azure service principal |
| Credential assignment, *Add by address* | SSH, SNMP, HTTP basic (iDRAC) |
| Custom SMTP password | HTTP basic, API token |

The **Assignments** tab on the Credentials list shows every assignment and what it covers.

![Credential assignments](images/credential-assignments.png)

### Assigning a credential to many devices

- **To devices matching a filter:** under *Applies to*, choose *Devices matching a filter* and fill in any of roles,
  manufacturers, platforms, sites, regions, device tags and statuses, plus *Other filters* (any NetBox device filter,
  as in the device list URL). A device must match every filter filled in, e.g. role *Server* and manufacturer *Dell*
  for every Dell server. Devices added later are covered automatically. The assignment's page shows the filter and
  links to the devices it matches.

- **From the assignment form:** when adding, the object picker takes several objects of the chosen type. Each gets its
  own assignment, with the same priority and tags; any that already have the credential are skipped.
![Adding an assignment](images/credential-assignment-add.png)

- **From a device:** the device page has an **Assign credential** button and a *Drift credentials* panel listing the
  credentials it will be collected with, in the order they are tried, and the assignment each comes from. On a stack
  member, the panel shows the switch the stack is collected through and that switch's credentials, and the button
  assigns to the whole virtual chassis.
- For a whole group, assign to the site, region, role, platform or a tag instead, so new devices are covered too.

## Backends

| Backend | Where the secret lives | Notes |
| --- | --- | --- |
| Local encrypted | NetBox database, envelope-encrypted | KEK from `DRIFT_KEK` or a key file; never in the database |
| Azure Key Vault reference (recommended) | Only in Key Vault | NetBox stores vault name, secret name, optional version. Rotating the secret in the vault takes effect on the next run. Entering a value in NetBox writes it straight to the vault (needs *set* permission) and keeps no copy; fields left blank keep their value in the vault, which also needs *get*. |
| 1Password item | Only in a 1Password vault | Read only: change it in 1Password. See [1Password](#1password). |
| 1Password Environment | Only in a 1Password Environment | Read only, as above. |
| Azure Key Vault key-wrap | NetBox database, envelope-encrypted | The KEK is a Key Vault key used through wrap/unwrap; it never leaves the vault |

A vault secret is either a single value (the type's main field) or a JSON object of secret fields, e.g.
`{"password": "...", "enable_secret": "..."}`.

### Which Azure Key Vault option?

Use the **reference** unless you have a reason not to. The difference is what Azure holds: the secret itself, or the
key that unlocks it.

| | Reference (recommended) | Key-wrap |
| --- | --- | --- |
| Azure holds | The secret | An encryption key, which never leaves the vault |
| NetBox's database holds | Only the vault and secret names | The secret, encrypted |
| Change a password | In the vault, or in NetBox | In NetBox |
| Other tools can share the secret | Yes | No |
| Set up in the vault | One secret and role assignment per credential | One key and role assignment for all credentials |
| Azure's log shows | Which secret was read | Only that the key was used |

Both need Azure to be reachable each time a credential is used: key-wrap has to ask the vault to unlock the secret, so
it is no protection against an Azure outage. Only *Local encrypted* works without Azure.

Choose key-wrap when you have many credentials and don't want a vault secret for each, but still want Azure to control
whether they can be decrypted.

**Authenticating to Azure:** the worker uses `DefaultAzureCredential`: a managed identity in Azure, or a service
principal from `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_CERTIFICATE_PATH` (or `AZURE_CLIENT_SECRET`).
Developer sign-ins on the server (`az login`, PowerShell) are never used. Give the same identity to the NetBox web
service as well as the workers: saving to a vault and **Test vault access** run in the web service.

With Azure role-based access, assign these roles on the individual secret or key, not on the whole vault:

| Need | Role | Scope |
| --- | --- | --- |
| Read a secret | Key Vault Secrets User | the secret |
| Also write it from NetBox | Key Vault Secrets Officer | the secret |
| Key-wrap mode | Key Vault Crypto Service Encryption User | the key |

Anyone who can add or change credentials can point one at any secret this identity can read, so keep its access narrow.

### Setting up key-wrap

Create an RSA key in the vault, assign the role above, and set `azure_keywrap_key_id` to
`https://<vault>.vault.azure.net/keys/<key>`. Without a version, new secrets use the latest one, and each credential
remembers the exact version it was encrypted with. After rotating the key in the vault, run
`python manage.py drift_rotate_kek --backend azure_keywrap` to move existing credentials to the new version, and only
then disable the old one.

### Moving a credential to another backend

Change **Backend** and save; the secret doesn't need retyping between *Local encrypted* and *key-wrap*. When moving to
a vault, NetBox deletes its stored copy only once it can read the vault's. If the secret isn't in the vault yet, enter
it on the form to write it there.

**Test vault access** on a credential confirms each secret can be read without returning it,
and points out one past its expiry date in Azure. If a vault is unreachable
the collection fails with a clear error and a health warning; the plugin never falls back to another credential.

### 1Password

Drift reads from 1Password with a **service account**, and never writes to it. Choose *1Password item* for logins that
people use too, and *1Password Environment* for secrets already kept as a project's variables. The vault or
Environment, and what to use in it, are picked from lists on the credential form.

**Setting it up**

1. In 1Password, put the device logins in a **dedicated vault** or Environment. A service account can't use Private,
   Employee or default Shared vaults.
2. Create a service account with **read** access to only that vault or Environment. Its access can't be changed
   afterwards: to add a vault, create a new one and replace it in NetBox.
3. Install the `onepassword` extra (it needs glibc 2.32 or later, so not Debian 11).
4. Give the service account's token to both the NetBox web service and the workers: in `OP_SERVICE_ACCOUNT_TOKEN`, or in
   a file named by `onepassword_token_file`, such as a Docker secret. It is never stored in the database.

Anyone who can add or change credentials can see the names of everything this service account can read, and use it, so
keep its access narrow.

**Items.** Drift finds values by field name. Case, spaces, hyphens and underscores don't matter.

| Drift field | Field in the item |
| --- | --- |
| Username | the built-in username, else `username` |
| Password | the built-in password |
| API key | `api_key`, else the built-in credential, else the password |
| SNMP community | `community`, else the password |
| Private key | `private_key`, else the key of an SSH Key item |
| Enable secret, key passphrase, SNMPv3 auth and privacy keys | `enable_secret`, `key_passphrase`, `auth_key`, `priv_key` |

**Environments.** Choose a variable for each of username, password and so on. They can be called anything. Only the
values a credential needs are read.

**Username.** Leave it empty in NetBox to use the one in 1Password. One entered in NetBox wins.
SSH Key items have no username of their own: enter it in NetBox, or add a field called `username` to the item. Ed25519,
ECDSA and RSA keys all work.

**Request limits.** 1Password limits a service account's reads per hour, and an account's requests per day. Each use of a
credential takes one request for an item, or one per variable plus one for an Environment, so prefer items for large
networks. If you reach the limit, set `vault_cache_seconds` so that a collection doesn't read the same credential for
every device.

Through the REST API, `vault_name` and `vault_secret_name` take a name or an ID. For an Environment,
`vault_secret_name` is the main secret's variable and the others go in `options`, e.g.
`{"variables": {"username": "SW_USER", "enable_secret": "SW_ENABLE"}}`.

## Encryption

1. Each secret blob is encrypted with AES-256-GCM under its own random data key (`cryptography`).
2. The data key is wrapped by a versioned key-encryption key (KEK). Only the wrapped key and ciphertext are stored.
3. The KEK comes from `DRIFT_KEK`, a root-readable file or Azure Key Vault. It is separate from Django's `SECRET_KEY`,
   so a database backup alone cannot decrypt anything.

### Rotating the KEK

```bash
python manage.py drift_generate_kek --version 2          # prints 2=<new key>
export DRIFT_KEK="2=<new key>,1=<old key>"               # new key first, old key still available
python manage.py drift_rotate_kek --dry-run
python manage.py drift_rotate_kek                        # re-wraps data keys; secrets are untouched
export DRIFT_KEK="2=<new key>"                           # remove the old key once rotation succeeds
```

## Handling rules

- Secret columns are excluded from change log snapshots, REST responses, GraphQL, CSV/table exports and events.
  Export templates cannot be assigned to credentials.
- Jobs receive a data source or credential ID, never a secret. Secrets are registered with a logging filter that masks
  them in job logs, and connection errors are sanitised before they reach logs, snapshots or deviations.
- `view_credential`, `add_credential` and `change_credential` are separate from data source permissions: users who can
  run a collector cannot see or export the credentials it uses.
- Every use updates *last used*. Three consecutive authentication failures raise a high-severity `compliance`
  deviation (resolved automatically after a success).
- Set *Rotation due / expires* on a credential to get email reminders before that date (Drift settings → System
  alerts; see [alerting](alerting.md#system-alerts-credential-reminders-and-data-source-errors)). Credentials due
  within the reminder window also appear in deviation digests.
