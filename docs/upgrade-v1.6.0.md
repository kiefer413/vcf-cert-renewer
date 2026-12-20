# Upgrade from v1.5.2 to v1.6.0

This is a proposed operator-controlled procedure. It does not authorize deployment, cleanup or renewal. v1.6.0 must be approved and its artifacts available before installation. Keep automated cleanup disabled during the initial upgrade; enabling it is a separate approval.

## Compatibility and preparation

No mandatory configuration migration or dependency upgrade is required. Existing authentication, DNS/ACME settings, `_FILE` secret handling, target approvals, certificate output and renewal/install journals retain their meaning. Requirements and shipped systemd units are unchanged from v1.5.2. Keep the existing interpreter/virtual environment and do not replace a site-specific service unit or drop-in with a repository example.

Add these settings explicitly to the protected environment during the separately approved upgrade, preserving every existing value:

```dotenv
TRUST_AUDIT_ENABLED=false
TRUST_SYNC_ENABLED=false
TRUST_CLEANUP_ENABLED=false
TRUST_CLEANUP_GRACE_DAYS=7
TRUST_CLEANUP_EXPIRED_ONLY=true
# Optional comma-separated exact SHA-256 fingerprints to retain:
TRUST_PROTECTED_SHA256=
```

All three opt-ins default to false when absent. Explicitly inspect for pre-existing experimental values; do not assume an old installation has no cleanup opt-in. Cleanup settings are process environment variables, not additions to the application's YAML schema. Do not copy example environment files over production credentials. Leave `TRUST_SYNC_ENABLED=false`: trust synchronization mutations are not part of this release.

Cleanup observation requires the existing explicit five-role `VCF_RENEW_TARGETS` policy, including Operations at `VCF_URL`. Legacy four-FQDN batch renewal configuration is still accepted for renewal; do not silently migrate it or change renewal approvals. Preparing five-role policy for cleanup requires separate review if the installation does not already use it. Standard cleanup uses verified HTTPS for all five endpoints and documented Operations certificate, adapter, resource, alert and global-setting read permissions. Delete privileges are required only for an approved cleanup identity.

An optional `OPERATIONS_API_TOKEN` or `OPERATIONS_API_TOKEN_FILE` supplies a separate Operations audit/cleanup token. Existing `VCF_API_TOKEN` or the existing authentication fallback remains usable when it is absent. Never set both direct and file-backed values for one secret. The optional token does not change renewal authentication. Do not rotate credentials merely to upgrade.

## Backup and Linux installation plan

1. Record the approved source commit/checksum manifest and the existing runtime version, source differences, service interpreter/working directory, environment file paths and resolved absolute `OUTPUT_DIR`. Record both timer enablement/activity states, scheduler/watchdog health and any unresolved operation journals. Stop if an operation is pending or the installation differs unexpectedly from the approved deployment baseline.
2. Arrange an exclusive maintenance window. Temporarily pause the renewal timer to prevent overlap and allow an active operation to finish; never kill an in-flight replacement. Record and temporarily pause the watchdog timer if needed to avoid planned-maintenance alerts. Do not start either application service as a preflight test.
3. Create a timestamped root-only backup outside the installation. Include the full existing source, configuration and secret files, virtual-environment/dependency information, systemd units and drop-ins, log configuration, and the complete resolved output directory even when it is outside the checkout. This includes ACME account state, certificates, renewal/install/cleanup journals, archive, scheduler and update-notification history. Preserve ownership, modes and timestamps. Generate and verify SHA-256 checksums without printing file contents. Keep existing historical backups unchanged.
4. Verify the approved v1.6.0 artifact in a separate staging directory. Compare every installed source file against its manifest. Replace only release-owned application/source/documentation files, preserving the existing installation path and permissions. Never use `git reset --hard`, `git clean`, or a broad directory synchronization that could erase untracked configuration or state. Do not install systemd units, change target policy or reinstall dependencies unnecessarily.
5. Load the existing protected environment without shell tracing or printing it. Verify version `vcf-cert-renewer 1.6.0`, module imports, CLI help and source checksums using the service's exact interpreter and working directory. Reconfirm cleanup is false. Use the same `OUTPUT_DIR`; do not test against an empty replacement state directory.
6. Populate the local public archive using the [archive procedure](certificate-archive.md), first with `--dry-run`. Select historical backup sources explicitly if desired. This writes only local public certificate history and does not issue, replace or delete appliance certificates.
7. Run the read-only commands below. Inspect all protection reasons and the reported Standard Certificate Validation value. An unavailable/malformed setting blocks cleanup; a false value reports its possible impact on replacement registration. Do not change the setting automatically. A plan candidate is eligible for a server-protected attempt, not proof of no consumers.
8. Check `status --all --json`, both timer/service states, the existing last scheduler completion, watchdog health and application logs. A temporarily paused timer or pre-existing stale state may explain a watchdog alert; do not run `scheduled` or `renew` merely to make status green. Restore the exact previous scheduler/watchdog operation only under the deployment authorization, with cleanup still false. Observe the next normal scheduled check and watchdog result without forcing renewal. This phase prepares those steps and executes none of them.

```sh
python3 -m vcf_cert_renewer --version
python3 -m vcf_cert_renewer trust authorization --json
python3 -m vcf_cert_renewer trust list --all --json
python3 -m vcf_cert_renewer trust cleanup --component operations --dry-run --json
python3 -m vcf_cert_renewer status --all --json
```

Read-only API commands require the protected environment and normal network access. Store inventory and plan output privately. Existing unresolved/review journals must be reconciled or reviewed, never removed. Initial upgrade approval does not authorize `--apply`, `--referenced`, certificate issuance or a renewal service start.

## Docker upgrade plan

Retain the existing image digest, Compose configuration, secret mounts, project name, resolved named volume and UID/GID 10001 access. Back up the entire persistent `/data` volume while the scheduler is quiescent, plus protected external configuration and secrets. Verify the backup checksums. Do not run a Linux and container scheduler concurrently against the same targets.

After separate deployment approval, select the reviewed image by immutable digest, retain the exact existing volume, and perform one-shot version/help, archive dry run and read-only inventory/cleanup checks with `docker compose run --rm --no-deps renewer ...`. An explicit command overrides `scheduler`. Do not start a second scheduler during validation. Keep `TRUST_CLEANUP_ENABLED=false` in `container.env`. Recreate only the renewer service after validation and authorization; do not delete the data volume, change secrets or modify unrelated containers. Verify the mounted volume identity, non-root write access, persisted archive/journals, Docker healthcheck, stdout events and next normal scheduler heartbeat. No `down -v` or Docker pruning is part of an upgrade.

## Rollback

If upgrade validation fails before scheduled processing resumes, keep the scheduler quiescent, restore the backed-up v1.5.2 runtime and configuration together, verify original checksums, ownership, imports and `vcf-cert-renewer 1.5.2`, and preserve the original resolved output path. For Docker select the saved v1.5.2 digest with the same volume and secret mounts. Restore the recorded timer/scheduler states only after validation.

If any operation occurred after upgrade, first preserve the latest journals, account state and artifacts. Do not overwrite them with an older snapshot, erase cleanup journals or blindly resume an uncertain operation. v1.5.2 cannot perform new cleanup reconciliation: keep a reviewed v1.6.0 tool copy available for read-only review/reconciliation or leave cleanup blocked pending operator recovery. Additive public archive files may remain when rolling back application code.

Application rollback does not undo a VMware deletion, certificate replacement or trust association change. Expired certificate restoration is not guaranteed; supported import may reject an expired certificate. Appliance backup recovery may involve downtime and rollback of newer data. Establish a recovery basis separately before any administrative deletion. Current health and a successful DELETE do not guarantee future signed certificate rotation compatibility.

## Later cleanup enablement

Only after separate approval and review of permissions, all five verified endpoints, archive coverage, grace/protection settings and a fresh dry run, set `TRUST_CLEANUP_ENABLED=true` using the normal configuration process. The shared scheduler cadence performs cleanup independently of renewal eligibility, after renewal processing; there is no separate cleanup timer in this release. Cleanup failures do not change renewal success. Each run attempts at most one new standard `force=false` deletion and never escalates it. Shared locks cover scoped renewal and SDDC installation, not every legacy manual command or external client; coordinate manual signing/import/replacement/batch renewal in an exclusive window. Post-deletion verification can span later scheduled checks; use [documented reconciliation](authentication.md) when appropriate. Individually approved referenced cleanup is a separate manual capability and is never enabled by this flag.
