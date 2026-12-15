# Authentication

Use one dedicated, non-interactive, least-privilege service account.

- Operations and native NSX use `VCF_API_TOKEN`. The token is exchanged at
  `VCF_TOKEN_ENDPOINT` for a short-lived bearer token. NSX accepts that VCF
  Identity Broker token; the client does not fall back to Basic/session auth.
- SDDC Manager and the domain-managed vCenter path use `SDDC_USERNAME` and
  `SDDC_PASSWORD` with `POST /v1/tokens`. The returned access token is kept in
  memory for the process.

Store credentials only in the root-owned production environment file or an
equivalently protected secret store. Do not put credentials in YAML, command
arguments, logs, issues, fixtures, or Git. TLS verification defaults to enabled;
disable it only for a controlled test environment.

## Operations trust authorization

Run `vcf-cert-renewer trust authorization --json` using the protected service environment or the same command arguments in the container. Success verifies read access to current user and certificate inventory only. Effective delete and import privileges remain UNKNOWN. Broker service identities can return empty local role lists. Never infer write access from those lists or from a successful GET.

An optional separate broker API token for Operations trust reads and controlled deletion can be provided through OPERATIONS_API_TOKEN or a mounted OPERATIONS_API_TOKEN_FILE. The broker and verified HTTPS endpoint stay the same. Fleet renewal and NSX continue using VCF_API_TOKEN. For least privilege review administration.api.read_access, administration.certificate.read, adapter/resource visibility and, only for approved operators, administration.certificate.delete or administration.certificate.import.

A referenced certificate can return HTTP 403 even after successful authentication. Check the Operations API and analytics audit logs before changing access. A reference error blocks retry even if the UI lists no objects. The journal preserves the original response status and a safe classification for new submissions. Reconciliation never repeats the DELETE.

### Protected deletions and Compute Manager checks

A recognized reference rejection records only allow-listed types. A
CERTIFICATE_AUTHORITY reference does not prove X.509 CA capability.
Unknown 403s and old journals stay blocked for review. A new inventory
can expose changed visible dependencies but cannot prove a hidden
reference has gone away. No journal permits automatic resubmission.
Review other fingerprints separately. An empty Trusted Objects field
does not authorize deletion.

Run `trust sync --component nsx --dry-run --json` with verified TLS.
Keep the resolve_check digest before operator-assisted Resolve on the
existing manager. Independently validate the proposed vCenter identity
and thumbprint. Stop if credentials must be changed or configuration
cannot be preserved. Never unregister the manager as part of this check.
Repeat with `--verify-resolve DIGEST` to require one matching manager,
the same visible noncredential settings and live TLS fingerprint, a
matching registered leaf, REGISTERED and UP. This cannot attest to
hidden credentials. No credential replay or PUT is performed.

### Explicit Compute Manager synchronization (opt-in)

The default is disabled. This separate command is never scheduled by renewal.
For a genuine mismatch first run a read-only plan:

    python3 -m vcf_cert_renewer trust sync --component nsx --compute-manager --dry-run --json

Only one existing vCenter manager with a known SHA256 registration is supported.
An UPDATE plan binds the endpoint, ID, revision, writable settings, health,
registered fingerprint and verified live certificate. Check the target against
an independent source. Securely retain the previous configuration, revision,
status, trust chain and a tested appliance recovery path. Confirm NSX backup
health, recovery access, the original vCenter account and its privileges.
A plan is not a backup. Never proceed without recovery and operator approval.

For a reviewed change use protected environment or mounted files accessible
only to the runtime user. Example paths for Linux or Docker secrets:

    NSX_COMPUTE_MANAGER_SYNC_ENABLED=true
    NSX_COMPUTE_MANAGER_VCENTER_USERNAME_FILE=/run/secrets/cm_user
    NSX_COMPUTE_MANAGER_VCENTER_PASSWORD_FILE=/run/secrets/cm_password

Direct names without _FILE also work. Never set both forms. The account
must be authorized to update this vCenter integration. The API does not
return the original login name, so verify account continuity independently.
Keep the NSX API token separate. Ensure the output volume is persistent.

Only after separate approval substitute the exact digest from the plan:

    python3 -m vcf_cert_renewer trust sync --component nsx --compute-manager --apply --approved-plan DIGEST --json

One revision-checked PUT uses UsernamePasswordLoginCredential, username,
password and the colon-separated SHA256 thumbprint. Custom extension
certificates, unknown fields, unsupported credentials and protected managers
are refused. No unregister, password readback or automatic retry.
The .compute-sync journal records intent before submission. With an unresolved
record, the apply path only reconciles. A dry run is a snapshot, not journal
clearance. VERIFIED requires a newer revision, unchanged visible configuration,
the expected live and registered leaf, REGISTERED and UP. It attests to
observed state, not the cause of the transition. On drift or rejection stop.
Review NSX tasks and audit logs. Use the existing manager's Resolve/Edit
workflow with verified current TLS and the approved original account if
needed. Restore prior settings through a separately approved supported
workflow. Never pin an old fingerprint to a different live certificate.
Retain pending journals and escalate unresolved recovery to support.
The PUT path has synthetic validation only.

### Fleet trust import

Scoped Operations and Automation renewals compare a complete validated
leaf-first chain against exact SHA256 inventory fingerprints over verified TLS.
An identical chain can skip POST. Replacement still uses the entire chain.
A missing member retains full import, including a new leaf. The CA-only
calculation is a planning function, not an enabled replacement policy.
Inventory presence does not establish a trust binding or authorize cleanup.
Single-certificate and unverified legacy paths do not use this optimization.
