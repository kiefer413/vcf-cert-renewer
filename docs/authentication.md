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

### Operations expired Trusted Certificates cleanup

`trust cleanup --component operations --dry-run --json` inventories and
classifies certificates with verified TLS. Set `TRUST_CLEANUP_ENABLED=true`
to opt in to standard apply and daily scheduler execution.
`TRUST_CLEANUP_EXPIRED_ONLY` defaults to true and must stay true.
`TRUST_CLEANUP_GRACE_DAYS` defaults to seven and can be increased. The
scheduler evaluates cleanup independently of renewal eligibility. It makes
at most one deletion attempt per run and uses force=false. Eligibility
requires fresh dependency evidence and exact X.509 evidence. Missing,
inconsistent or unavailable diagnostics protect the certificate. Every
ADAPTER_INSTANCE reference protects the certificate as a potential
trust anchor for signed replacement, even when endpoint TLS is healthy
and presents a different leaf. Other registered consumers are protected.
The server retains its reference check.

The persistent public archive supplies X.509 material. Set
`TRUST_CLEANUP_CERTIFICATE_DIR` only for external public PEM certificates
named by lowercase SHA-256 with a .pem suffix. Missing or mismatched
evidence stays protected. Use `TRUST_PROTECTED_SHA256` for explicitly
protected fingerprints. Provide all five roles in the normal target
policy. The provider locks the existing scoped renewal, SDDC install
and Compute Manager journals while applying. Coordinate other
administrative clients and VCF jobs separately. Existing audit journals
remain available. The old single-leaf staging CLI is read-only.

An acknowledged deletion is VERIFY_PENDING until two complete collection
intervals are recorded against unchanged inventory, TLS and adapter
configuration, with advancing telemetry and no new active alarms.
Run `trust cleanup --component operations --reconcile --json` to sample
the pending journal without issuing DELETE, or let subsequent enabled
scheduler runs reconcile it. The status JSON and VCF-7108 log show the
cleanup state. An opaque refusal, interrupted submission with no durable
204, or unexpected state goes to REVIEW_REQUIRED and requires review.
An attempt remains durable and cannot be resubmitted. Older DELETED
journals retain their historical meaning.

### Optional Operations dependency diagnostic

Run the concrete provider locally on the Operations appliance under an
already authorized administrator identity:

    python3 -m vcf_cert_renewer.operations_dependencies --allow-local-read SHA256

The same module file also runs standalone under Python 3. It uses
noninteractive local PostgreSQL access and a bounded repeatable-read,
read-only transaction. It pins the installed 9.1.2.0 component version
and the persistence and model artifact hashes for appliance build 25946717.
It checks SQL column types and parses the certificate's stored reference
list as bytes without Java deserialization. It independently checks
adapter certificate IDs and searches the relevant integration registers.
Opaque and unregistered consumers are outside this evidence.

To opt in on the renewer, set `TRUST_CLEANUP_DIAGNOSTIC` to an absolute
operator-owned executable. It receives the fingerprint as its only
argument and must execute the above provider on the configured Operations
appliance using existing authorized access. For example, an approved
local launcher can exec the standalone provider with
`--allow-local-read "$1"`. Across hosts, use the administrator's existing
authorized, host-verified transport. Keep the executable and access
configuration under administrator control. No DB credentials or PostgreSQL
client are required on the renewer host. The cleanup planner validates
schema 2, the build, appliance hostname, exact fingerprint and freshness.
Known consumers and diagnostic failures protect the certificate. No
registered references can qualify for force=false after the usual gates.
A sole self-reference requires individual review.

For individually approved self-reference cleanup, also set
`TRUST_CLEANUP_SELF_REFERENCES_ENABLED=true`. The scheduler never submits
force=true. With a configured diagnostic, an eligible standard apply
rechecks that there are zero registered references before intent.

Use `trust cleanup --component operations --self-reference --fingerprint
FP --dry-run --json` to produce the plan. Apply requires `--apply
--approved-plan DIGEST --reviewed-empty FP` in place of dry-run. This
explicit acknowledgement means the operator reviewed the single
self-reference and the absence of other consumers. Confirm recovery
coverage, coordinate a maintenance window, and monitor TLS, adapter
collection and alarms over two full collection intervals after apply.
The write path rechecks reference evidence immediately before durable
intent and sends at most one force=true request. The scheduled path
cannot enter this mode. This interface cannot attest to an external
diagnostic's implementation or prevent a concurrent server-side change.
An authoritative supported dependency interface, atomic conditional
deletion and verified recovery would be needed for unattended force.

### Persistent public certificate archive

Issuance archives existing lego public certificates before lego can overwrite
them. The signing and chain-building paths store new public certificates and
previous full chains. Each chain member is a separate SHA-256-indexed PEM under
`OUTPUT_DIR/.certificate-archive`. Entries are immutable and deduplicated.
Archive errors emit a fixed warning and do not interrupt issuance or replacement.
The cleanup path protects a fingerprint when its archive material is missing,
malformed or inconsistent. Archive entries are retained after expiry and after
Operations cleanup.

Keep the existing Linux output directory or Docker/Kubernetes `/data` mount
persistent and include it in state backups. Archive population reads selected
directories without recursion and reads regular members of explicitly named
tar backups without extracting files. It writes only reconstructed public
certificates. First inspect the planned fingerprints.

    python3 -m vcf_cert_renewer trust archive --existing --backup /path/to/selected.tar --dry-run

Remove --dry-run to populate the persistent archive when authorized.
Repeat --directory for additional certificate directories. The cleanup engine
consults this archive first. TRUST_CLEANUP_CERTIFICATE_DIR remains available for
external material if a fingerprint has no archive entry. The archive is not
a VMware recovery backup and holds no private keys.
