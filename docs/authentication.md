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
