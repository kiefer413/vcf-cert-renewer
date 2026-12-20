# Trust inventory and supported cleanup

The candidate provides certificate inventory, audit and standard Operations cleanup through documented public APIs. Standard writes are disabled until `TRUST_CLEANUP_ENABLED=true`. Referenced deletion is an individually approved administrator operation and is never scheduled. See [permissions, exact commands and recovery](authentication.md).

```sh
vcf-cert-renewer trust list --all --json
vcf-cert-renewer trust list --expired --component operations
vcf-cert-renewer trust audit --json
vcf-cert-renewer trust cleanup --component operations --dry-run --json
vcf-cert-renewer status --all --json
```

Public certificates are retained in the persistent output archive by exact SHA-256. Missing, corrupt or ambiguous archived evidence protects the certificate. CA, active endpoint, explicit fingerprint, validity and grace checks protect other certificates. Dry runs label candidates for a server-enforced `force=false` attempt. They do not prove an absence of references. A server refusal is never escalated automatically.

## Verified read paths

- Operations 9.1 public OpenAPI at /suite-api/doc/openapi/v3/public-api.json documents GET /suite-api/api/certificate (certificates with thumbprint, issuedTo, issuedBy and expires), /suite-api/api/adapters (adapterInstancesInfoDto) and /suite-api/api/resources/{id} (resourceStatusStates). Use a broker bearer token with certificate, adapter and resource read access. Collection state is an indicator, never a dependency proof. The public certificate listing omits trusted objects, PEM and the UI category. Exact SHA-256 joins can supply X.509 data from other sources. Unknown timezone formats have unknown expiry. POST import and DELETE by thumbprint with force defaulting to false do not supply a complete backup or a reversible adapter binding update.
- [NSX Manager API v1](https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/system_fabric_compute_managers.html) requires bearer access to GET /api/v1/fabric/compute-managers, /api/v1/fabric/compute-managers/{id}/status and /api/v1/trust-management/certificates. Join machine_ssl_cert_id to exactly one PEM and compare against configured vCenter only. Registration and connection are separate signals. The manager PUT is a full configuration operation. GET does not disclose reusable credential material. No safe credential-preserving trust-only change was established.
- [SDDC Manager](https://developer.broadcom.com/xapis/sddc-manager-api/latest/v1/sddc-manager/trusted-certificates/get/) uses the existing token exchange with trust-store read access. GET /v1/sddc-manager/trusted-certificates returns elements with alias and certificate PEM. Trust-chain consumers are unknown.
- [vCenter](https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/vcenter/certificate-management/vcenter/trusted-root-chains/get/) documents a session-authenticated root-chain listing. No vSphere session is provisioned here. vCenter and Automation are covered by live TLS only. Fleet certificate management and Automation service certificate operations do not establish adapter trust mappings. No VECS access is used.

## Limits and history

Public inventory omits complete adapter certificate associations. Successful collection does not prove that an old trust reference is unused. The documented DELETE supports `force=false` reference enforcement and individually approved `force=true`; its success requires independent post-deletion verification. Manual supported UI checks can be necessary for referenced deletion. No appliance database access, Java serialization parser or dependency launcher is included.

Existing historical B25/B34 and controlled cleanup journals retain their original meaning. They prevent duplicate mutation attempts. New deletes use persistent per-fingerprint intent and require two complete collection intervals before VERIFIED. Unknown outcomes remain REVIEW_REQUIRED and are never retried automatically. Normal expired-certificate import and restoration of previous trust bindings are not guaranteed. Current health does not establish future signed rotation compatibility.

NSX Compute Manager synchronization and experimental Fleet import behavior are excluded. Read-only inventory may report NSX registration comparisons without performing a manager update. Cleanup failures do not change renewal success or prevent future renewal checks. Linux and Docker use the same persistent output and journal logic.
