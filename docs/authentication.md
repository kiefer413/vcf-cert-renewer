# Operations certificate cleanup permissions

Use `trust authorization --json` with the protected Linux environment or Docker secret mounts to check authenticated certificate inventory access. Read access does not prove delete access. A separate `OPERATIONS_API_TOKEN` or `OPERATIONS_API_TOKEN_FILE` may be configured for Operations audit and cleanup. Existing renewal credentials continue to be used by renewal.

Use a role with documented API read permissions for certificate, adapter, resource, alert and global-setting inventory. Grant certificate deletion only to the identity approved to perform cleanup. An HTTP 403 can reflect permissions or certificate references. The application preserves a refusal and never escalates it into a forced deletion.

## Standard cleanup

Populate the persistent public certificate archive with `trust archive --existing`, explicitly selected `--directory` paths or selected `--backup` tar files. The archive is indexed by exact SHA-256 and stores public certificates only. Keep the output directory persistent on Linux or the `/data` volume persistent in Docker. A separate PEM directory is optional for certificates the application has never managed.

Inspect `trust cleanup --component operations --dry-run --json`. A candidate must have verified archived X.509 evidence, be an expired leaf, be outside `TRUST_CLEANUP_GRACE_DAYS` (default seven, configurable 0–36500), and pass active endpoint, CA, explicit fingerprint and visible consumer protection. Set `TRUST_PROTECTED_SHA256` to comma-separated fingerprints to preserve additional certificates.

Public inventory does not expose complete adapter certificate associations. `DELETE /suite-api/api/certificate?thumbprint=...&force=false` is the authoritative server-side reference enforcement for a standard deletion attempt. It is a mutation, not a read-only dependency query. Candidate selection does not prove that the certificate is unused. A reference refusal protects the certificate. No automatic force escalation exists.

Standard apply requires `TRUST_CLEANUP_ENABLED=true` and `trust cleanup --component operations --apply --json`. The same opt-in allows standard scheduler cleanup independently of target renewal eligibility. Each run attempts at most one certificate. Cleanup failures are advisory to renewal. The cleanup lock coordinates with scoped renewal and SDDC installation locks. Legacy manual signing, import, replacement and batch renewal commands are not all covered by these locks: do not run them concurrently with cleanup. Other clients can still change appliance state concurrently.

Every plan reports the documented `ENABLE_CERTIFICATE_VALIDATION_STANDARD_WAY` value through `GET /suite-api/api/deployment/config/globalsettings/{key}`. A disabled value is reported with its potential effect on replacement registration. The application never changes the setting. An unavailable or malformed prerequisite response blocks observation and deletion.

## Individually approved referenced cleanup

Use this only after an administrator has independently verified the replacement association and all affected Trusted Objects in the supported Operations UI. Presence in global inventory is insufficient. Verify the replacement fingerprint against current TLS, configuration continuity and collection health, and accept the recovery limitations before preparing a plan.

Example with synthetic values and a configured endpoint:

```sh
python3 -m vcf_cert_renewer trust cleanup --component operations --referenced \
  --fingerprint "$EXPIRED_SHA256" --replacement-fingerprint "$CURRENT_SHA256" \
  --replacement-endpoint "$CONFIGURED_ENDPOINT" \
  --confirmed-replacement-trust --trusted-object "integration-name" --dry-run --json
```

Repeat `--trusted-object` for every reviewed affected object. The administrator confirmation attests to the replacement trust association and review of those objects. It does not claim complete discovery of all consumers. The archive must contain both exact certificates. The replacement must be valid, have the configured endpoint DNS SAN and match the live verified TLS fingerprint and Operations inventory. The target must still be expired, be a leaf, and pass active endpoint and explicit fingerprint protection.

After individual approval of that exact plan, repeat the same arguments with `--apply --yes --approved-plan DIGEST` instead of `--dry-run`. If the configured grace period has not elapsed, preparing and applying also require an explicitly approved `--grace-exception "$EXPIRED_SHA256"`. The request uses the documented `force=true` parameter exactly once. A fresh inventory, plan and live identity comparison precede durable intent and submission. No database access, internal API, binary inspection or dependency launcher is supported. Unattended forced cleanup is unavailable.

## Verification and recovery

HTTP 204 starts `VERIFY_PENDING`. Reconciliation compares inventory, live fingerprints, adapter configurations, collection state and active alarms, and requires advancing heartbeats and available collection timestamps over two complete collection intervals. Use `trust cleanup --component operations --reconcile --json`, or subsequent enabled scheduled checks. Reconciliation never repeats DELETE. A timeout, unexpected response, drift, new active alarm or uncertain outcome requires review. Existing B25/B34 and other historical journals remain protected and are not rewritten as new attempts.

The API does not expose all associations or credential contents. Verification covers the documented visible fields. For referenced deletion, the operator must also inspect remaining associations and security policies in the supported UI. Successful current collection or deletion does not establish future signed certificate rotation compatibility. Restoring an expired certificate is not guaranteed. Normal import may reject it, and appliance recovery can involve downtime and rollback of newer data. Establish a suitable recovery basis for each administrative operation.

References: [Certificate DELETE](https://developer.broadcom.com/xapis/vcf-operations-api/latest/suite-api/api/certificate/delete/), [certificate inventory](https://developer.broadcom.com/xapis/vcf-operations-api/latest/suite-api/api/certificate/get/), [global settings](https://developer.broadcom.com/xapis/vcf-operations-api/latest/deployment/), [adapter certificate workflow](https://knowledge.broadcom.com/external/article/315906/how-to-renew-an-adapter-certificate-or-c.html).


For initial installation or a v1.5.2 upgrade, keep cleanup disabled and follow the
[upgrade/rollback procedure](upgrade-v1.6.0.md). Initial archive population is
covered by the [public certificate archive guide](certificate-archive.md).
