# Troubleshooting

- **OAuth failures:** verify the token endpoint, token validity, system clock,
  and service-account roles.
- **SDDC authentication:** verify `SDDC_USERNAME`, `SDDC_PASSWORD`, and account
  permissions. The VCF API token is not used as an SDDC password.
- **Empty/ambiguous discovery:** confirm the exact FQDN and Fleet visibility.
- **DNS-01:** verify public delegation, TCP/UDP 53 reachability, TSIG name,
  algorithm, secret, and narrow update policy.
- **CSR task succeeds but no CSR appears:** allow the built-in bounded inventory
  propagation retries; the tool does not create a second CSR automatically.
- **Import fails:** confirm the leaf identity and CSR public key match.
- **Apply/verification fails:** inspect task state, DNS/SNI, certificate chain,
  and activation delay. Do not blindly repeat a mutation.
- **Interrupted after import:** select the already imported certificate by its
  SHA-256 thumbprint, then run explicit replace and verify commands.

Run `plan <fqdn>` first. It reports `No changes have been made.` and provides
the safest diagnostic snapshot.


## Certificate cleanup

Keep automated cleanup disabled during an initial upgrade; see the
[upgrade and rollback plan](upgrade-v1.6.0.md). Use
`trust cleanup --component operations --dry-run --json` with the protected
production environment to inspect protection reasons and the public Standard
Certificate Validation setting. This does not submit DELETE.

- `X509_UNAVAILABLE` / `X509_UNVERIFIED`: populate or verify the exact public
  certificate in the [persistent archive](certificate-archive.md). Do not infer CA
  status from a subject, filename or UI category. Missing evidence stays protected.
- `CA`, `PROTECTED`, `KNOWN_CONSUMER` / `GRACE_PERIOD`: the certificate is retained
  by policy. A different live certificate does not prove a historical binding is unused.
- `REFERENCED`: the server refused a standard deletion. This does not authorize
  `force=true`. Review affected Trusted Objects and replacement associations through
  supported UI workflows before proposing an individual administrative operation.
- `BLOCKED_OR_UNCERTAIN`: preserve output and journals; check documented API read
  permissions, target policy, verified TLS, global-setting access, archive and locks.
  Do not disable TLS validation, introduce database inspection or clear journals.
- `VERIFY_PENDING`: HTTP 204 was acknowledged, but two complete collection intervals
  and health comparisons are not yet reconciled. Use
  `trust cleanup --component operations --reconcile --json`; it never repeats DELETE.
- `REVIEW_REQUIRED`: do not automatically retry, erase intent or restore an older
  journal. Compare supported inventory and health evidence and arrange operator recovery.

A false `ENABLE_CERTIFICATE_VALIDATION_STANDARD_WAY` can affect registration of
replacement certificates. The application does not change it; activation is a
separate environment-wide administrative decision. Complete adapter associations
are not exposed by public inventory. Current health does not establish future
signed rotation compatibility. Restoring an expired certificate is not guaranteed;
application rollback does not reverse an appliance certificate deletion.
