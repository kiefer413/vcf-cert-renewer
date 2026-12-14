# Trust inventory on Linux and Docker

This candidate includes one manual Operations staging-leaf validation path. Automatic writes and broad apply remain blocked. Scheduled audit is optional. NSX sync planning distinguishes healthy matches, uncertain registration and cases requiring an in-place Resolve review. No manager update is submitted.

## Controlled staging trial

Use the same persistent private output directory as renewal. Run `trust cleanup --component operations --dry-run --fingerprint SHA256 --recovery-pem leaf.pem --json` with a single canonical PEM. Review the returned plan, every adapter baseline, any pending operations, all endpoint fingerprints and the current Trusted Objects grid. A blank cell alone cannot prove non-use. Stop on any reference or change. The supported API cannot export these relationships. The operator must explicitly accept residual uncertainty.

Only after single-operation approval, replace --dry-run with --apply and supply --approved-plan DIGEST and --reviewed-empty SHA256. A separate --grace-exception SHA256 requires approval specific to that leaf. Never schedule this exception. The client records intent and recovery PEM before a single non-forced DELETE. A repeat with the same state directory only checks inventory. Apply exits nonzero while operator verification remains outstanding. Do not remove the journal. Verify exact inventory difference, authenticated access, live fingerprints, collection and alerts over two full intervals. If recovery is authorized and absence confirmed, import the exact leaf as certificateFile and verify dependencies independently. Binding restoration is unproven.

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

Set TRUST_AUDIT_ENABLED=true for advisory checks after renewal. Default false avoids adding network traffic to existing deployments. TRUST_SYNC_ENABLED and TRUST_CLEANUP_ENABLED default false. TRUST_CLEANUP_EXPIRED_ONLY must stay true. TRUST_CLEANUP_GRACE_DAYS defaults to 7, with the boundary inclusive. TRUST_PROTECTED_SHA256 accepts comma-separated lowercase fingerprints. Every entry remains protected from automatic removal even after grace. Missing references, ambiguous identity, active chains, pending operations and absent recovery data cannot grant permission. Same-subject matches are suspicion only. Missing leaf entries may reflect CA-based trust. A category label cannot establish CA status.

The scheduler locks .trust and atomically persists summary counts and a digest. Identical inventories suppress repeated findings. Inspect status JSON trust.checked for freshness. Existing renewal journals and watchdog health remain separate. Controlled trials use a separate .trust-delete-<fingerprint> journal. Recovery and final health sign-off are manual.
