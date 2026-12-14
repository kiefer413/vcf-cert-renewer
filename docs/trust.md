# Trust inventory on Linux and Docker

Version 1.6.0 supports read-only audits. No provider has demonstrated all required dependency, recovery and health checks for safe writes. Both apply commands return a nonzero exit code and APPLY_BLOCKED. The scheduler treats enabled write requests as blocked plans. It never writes to appliance trust stores.

Use the existing systemd environment files or Compose env_file and the same VCF_RENEW_TARGETS mapping used for scheduled renewal. On Linux run the installed CLI in the protected service environment. In Compose prefix the arguments after the executable with `docker compose run --rm renewer`. Keep the persistent output directory private. No extra unit is needed.

```sh
vcf-cert-renewer trust list --all --json
vcf-cert-renewer trust list --expired --component operations
vcf-cert-renewer trust audit --json
vcf-cert-renewer trust sync --dry-run --component nsx
vcf-cert-renewer trust cleanup --dry-run
vcf-cert-renewer status --all --json
```

Sources are operations, nsx, sddc and endpoints. All filters use verified TLS on configured endpoints for comparison. Missing data can produce partial results. Inspect errors and exit status. JSON is pretty printed by default and compact with --json. Treat output as sensitive inventory.

## Verified read paths

- Operations 9.1 public OpenAPI at /suite-api/doc/openapi/v3/public-api.json documents GET /suite-api/api/certificate (certificates with thumbprint, issuedTo, issuedBy and expires), /suite-api/api/adapters (adapterInstancesInfoDto) and /suite-api/api/resources/{id} (resourceStatusStates). Use a broker bearer token with certificate, adapter and resource read access. Collection state is an indicator, never a dependency proof. The public certificate listing omits trusted objects, PEM and the UI category. Exact SHA-256 joins can supply X.509 data from other sources. Unknown timezone formats have unknown expiry. POST import and DELETE by thumbprint with force defaulting to false do not supply a complete backup or a reversible adapter binding update.
- [NSX Manager API v1](https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/system_fabric_compute_managers.html) requires bearer access to GET /api/v1/fabric/compute-managers, /api/v1/fabric/compute-managers/{id}/status and /api/v1/trust-management/certificates. Join machine_ssl_cert_id to exactly one PEM and compare against configured vCenter only. Registration and connection are separate signals. The manager PUT is a full configuration operation. GET does not disclose reusable credential material. No safe credential-preserving trust-only change was established.
- [SDDC Manager](https://developer.broadcom.com/xapis/sddc-manager-api/latest/v1/sddc-manager/trusted-certificates/get/) uses the existing token exchange with trust-store read access. GET /v1/sddc-manager/trusted-certificates returns elements with alias and certificate PEM. Trust-chain consumers are unknown.
- [vCenter](https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/vcenter/certificate-management/vcenter/trusted-root-chains/get/) documents a session-authenticated root-chain listing. No vSphere session is provisioned here. vCenter and Automation are covered by live TLS only. Fleet certificate management and Automation service certificate operations do not establish adapter trust mappings. No VECS access is used.

## Policy and recovery

Set TRUST_AUDIT_ENABLED=true for advisory checks after renewal. Default false avoids adding network traffic to existing deployments. TRUST_SYNC_ENABLED and TRUST_CLEANUP_ENABLED default false. TRUST_CLEANUP_EXPIRED_ONLY must stay true. TRUST_CLEANUP_GRACE_DAYS defaults to 7, with the boundary inclusive. TRUST_PROTECTED_SHA256 accepts comma-separated lowercase fingerprints. Every entry remains protected even after grace. Missing references, ambiguous identity, active chains, pending operations and absent recovery data cannot grant permission. Same-subject matches are suspicion only. Missing leaf entries may reflect CA-based trust. A category label cannot establish CA status.

The scheduler locks .trust and atomically persists summary counts and a digest. Identical inventories suppress repeated findings. Inspect status JSON trust.checked for freshness. Existing renewal journals and watchdog health remain separate. No appliance mutation journal or recovery replay is created in this audit-only release. Before any future write provider is enabled, require complete references, verified backup and rollback, immediate plan comparison, durable intent, outcome reconciliation and post-change integration health checks.
