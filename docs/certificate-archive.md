# Persistent public certificate archive

The archive is `OUTPUT_DIR/.certificate-archive/<sha256>.pem`. Each file contains one canonical public X.509 certificate. SHA-256 is calculated from that individual certificate, not the PEM text, filename, subject or a complete chain. Chains are split and deduplicated. Private keys are never written to the archive. Expired certificates are retained indefinitely for classification and audit; there is no automatic archive pruning.

Lifecycle hooks preserve existing lego certificates before signing overwrites them, archive the signed leaf/issuer, preserve old and new fullchains, and archive explicitly imported certificate material. Hooks are best effort: an archive failure emits `CERTIFICATE_ARCHIVE_WRITE_FAILED` without changing issuance or installation. A missing historical certificate cannot be reconstructed from its fingerprint alone.

Archive writes use protected temporary files, fsync and atomic publication. Existing files are verified rather than overwritten. A corrupt file or fingerprint mismatch protects the affected certificate from cleanup. Protect the entire output directory and include the archive in normal backups.

## Initial population and selected historical material

Use the same interpreter, protected environment and `OUTPUT_DIR` as the installed application. These commands do not call VMware, ACME or DNS. The first is a filesystem-only dry run; the second writes public archive files locally.

```sh
python3 -m vcf_cert_renewer trust archive --existing --dry-run
python3 -m vcf_cert_renewer trust archive --existing
```

`--existing` scans the flat output directory and recognized `acme/*/certificates` and `lego*/certificates` directories. It does not recursively scan the filesystem. Explicit source directories are also flat scans:

```sh
python3 -m vcf_cert_renewer trust archive --directory /protected/public-certificates --dry-run
python3 -m vcf_cert_renewer trust archive --backup /protected/selected-history.tar --dry-run
```

Remove `--dry-run` only after reviewing the selected sources. Repeat `--directory` or `--backup` as needed. Supported certificate suffixes are `.crt`, `.cer`, `.pem`, `.issuer` and `.der`; key/CSR/private-key names are excluded. Mixed PEM input contributes only certificate blocks. Selected tar archives are streamed without extraction; absolute paths, traversal, links, non-regular members and oversized sources are rejected or skipped. Inspect the reported `rejected` count; success does not prove that every historical certificate was found. Backup files may contain secrets even though the archive excludes keys: keep the original backup protected.

Cleanup first uses this archive. Optional `TRUST_CLEANUP_CERTIFICATE_DIR` material remains available for certificates never managed by the application, using exact `<sha256>.pem` matching. Administrators do not need to maintain that directory for certificates already archived.

## Persistence and migration

Linux must retain the exact output path and its ownership/permissions. A relative `OUTPUT_DIR` is resolved from the application's working directory: do not move the working directory without preserving that resolution. Docker stores the archive under `/data/.certificate-archive` on the existing persistent volume. Preserve the Compose project and volume identity when replacing containers; never use `down -v` to upgrade.

Back up the archive alongside ACME accounts, certificate outputs and all journals. Application rollback may leave these additive public files intact; do not erase operation history to allow another attempt. See [v1.5.2 upgrade and rollback](upgrade-v1.6.0.md) and [cleanup permissions and approval](authentication.md).
