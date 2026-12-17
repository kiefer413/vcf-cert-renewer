"""Read-only trust inventory. No provider currently proves safe mutation."""
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import tarfile
from urllib.parse import urlsplit
from uuid import UUID

from cryptography import x509

from .auth import exchange_token
from .client import VcfApiClient
from .nsx_client import NsxApiClient
from .scoped_renewal import _live, _fingerprint
from .sddc_client import SddcApiClient
from .sddc_install import _load, _locked_state, _write

SOURCES = ("operations", "nsx", "sddc", "endpoints")
EVENTS = {"EXPIRED": "VCF-7100", "SUSPECTED_STALE": "VCF-7101",
          "MISMATCH": "VCF-7102", "SYNC_REQUIRED": "VCF-7103",
          "DEPENDENCIES_UNKNOWN": "VCF-7104", "PROTECTED": "VCF-7105",
          "INCOMPLETE": "VCF-7106", "APPLY_BLOCKED": "VCF-7107"}


def extension(cert, kind):
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def metadata(cert):
    bc = extension(cert, x509.BasicConstraints)
    ku = extension(cert, x509.KeyUsage)
    san = extension(cert, x509.SubjectAlternativeName)
    uses = ("digital_signature", "content_commitment", "key_encipherment",
            "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign")
    def date(name):
        return getattr(cert, name + "_utc", None) or getattr(cert, name).replace(tzinfo=timezone.utc)
    return dict(subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
                fingerprint=_fingerprint(cert), serial=hex(cert.serial_number),
                not_before=date("not_valid_before").isoformat(),
                not_after=date("not_valid_after").isoformat(),
                dns_sans=san.get_values_for_type(x509.DNSName) if san else [],
                basic_constraints=dict(ca=bc.ca, path_length=bc.path_length) if bc else None,
                key_usage=[k for k in uses if getattr(ku, k)] if ku else None)


def operations_entry(item):
    fp = item["thumbprint"].lower()
    if not re.fullmatch("[0-9a-f]{64}", fp):
        raise ValueError("Invalid thumbprint")
    # Operations returns Java Date.toString in the appliance timezone.
    stamp = item["expires"].split()
    zone = {"UTC": "+0000", "GMT": "+0000", "CET": "+0100", "CEST": "+0200"}.get(stamp[-2])
    expiry = None
    if zone:
        stamp[-2] = zone
        expiry = datetime.strptime(" ".join(stamp), "%a %b %d %H:%M:%S %z %Y")
    return dict(source="operations", resource_id=fp, fingerprint=fp,
                subject=item["issuedTo"], issuer=item["issuedBy"],
                not_after=expiry.astimezone(timezone.utc).isoformat() if expiry else None,
                serial=None, not_before=None, dns_sans=None, basic_constraints=None,
                key_usage=None, certificate_type="UNKNOWN", trusted_objects=None)


def get(client, path):
    response = client._request("GET", path, allow_redirects=False)
    if response.status_code != 200:
        raise ValueError("Unexpected inventory response")
    return response.json()


def nsx_entries(client, targets, live):
    path = "/api/v1/fabric/compute-managers"
    managers = get(client, path)
    inventory = get(client, "/api/v1/trust-management/certificates")
    for page in (managers, inventory):
        if page.get("cursor") or page.get("result_count", len(page["results"])) != len(page["results"]):
            raise ValueError("Incomplete NSX inventory")
    records = []
    for item in inventory["results"]:
        cert = x509.load_pem_x509_certificate(item["pem_encoded"].encode())
        records.append(dict(metadata(cert), source="nsx", resource_id=item["id"],
                            certificate_type=item.get("category"), trusted_objects=None,
                            dependencies=[service for use in item.get("used_by", [])
                                          for service in use.get("service_types", [])]))
    checks = []
    for manager in managers["results"]:
        ident = str(UUID(manager["id"]))
        state = get(client, path + "/" + ident + "/status")
        matches = [r for r in records if r["resource_id"] == state.get("machine_ssl_cert_id")]
        fp = live.get("VCENTER") if manager["server"].lower() == targets.get("VCENTER") else None
        registered = None
        for row in matches:
            row["dependencies"].append(ident)
        if len(matches) == 1:
            registered = matches[0]["fingerprint"]
            matches[0]["live_fingerprint"] = fp
        comparison = "UNKNOWN"
        if registered and fp:
            comparison = "MATCH" if registered == fp else "MISMATCH"
        # Compare visible configuration without exporting or hashing credential material.
        fields = {k: v for k, v in manager.items() if not k.startswith("_") and k not in
                  {"credential", "certificate", "thumbprint"}}
        config_hash = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
        checks.append(dict(manager_id=ident, configuration_sha256=config_hash, registered=registered, live=fp, comparison=comparison,
                           registration=state.get("registration_status"),
                           connection=state.get("connection_status")))
    return records, checks


def classify(rows, live, now, grace, protected):
    counts = Counter((r["source"], r["fingerprint"]) for r in rows)
    parsed = {r["fingerprint"]: r for r in rows if r.get("serial")}
    for row in rows:
        fp = row["fingerprint"]
        if row["source"] == "operations" and fp in parsed:
            for field in ("basic_constraints", "key_usage", "serial", "dns_sans", "not_before", "not_after"):
                row[field] = parsed[fp][field]
        flags = []
        expiry = datetime.fromisoformat(row["not_after"]) if row["not_after"] else None
        row["expired"] = expiry <= now if expiry else None
        row.setdefault("dependencies", [])
        row.setdefault("live_fingerprint", fp if fp in live.values() else None)
        if row["expired"]:
            flags.append("EXPIRED")
            if now < expiry + timedelta(days=grace):
                flags.append("GRACE_PERIOD")
            flags.append("REFERENCED" if row["dependencies"] or row.get("trusted_objects")
                         else "DEPENDENCIES_UNKNOWN")
        if not expiry:
            flags.append("EXPIRY_UNKNOWN")
        if fp in live.values():
            flags.append("ACTIVE")
        if fp in protected:
            flags.append("ADMIN_PROTECTED")
        if (row["basic_constraints"] or {}).get("ca") or "key_cert_sign" in (row["key_usage"] or []):
            flags.append("CA")
        if counts[row["source"], fp] > 1:
            flags.append("DUPLICATE")
        identity = (row["issuer"] + row["subject"]).lower()
        if "staging" in identity:
            flags.append("STAGING")
        if "vmware" in identity or "broadcom" in identity:
            flags.append("INTERNAL")
        if row["source"] == "operations" and "ACTIVE" not in flags:
            peers = [p for p in rows if p["source"] == "endpoints" and p["subject"] == row["subject"]]
            if len(peers) == 1:
                flags.append("SUSPECTED_STALE")
                row["live_fingerprint"] = peers[0]["fingerprint"]
                if not counts["operations", peers[0]["fingerprint"]]:
                    flags.append("LIVE_LEAF_ABSENT")
        row.update(flags=flags, protected=True, eligible=False, action="RETAIN",
                   replacement="SUSPECTED" if "SUSPECTED_STALE" in flags else "UNKNOWN",
                   reason="ACTIVE" if "ACTIVE" in flags else "DEPENDENCY_AND_RECOVERY_UNPROVEN")


def audit(settings, env, component=None):
    from .monitoring import policy
    targets, _ = policy(env)
    settings = replace(settings, verify_tls=True, nsx_verify_tls=True)
    rows, checks, errors, live = [], [], {}, {}
    for kind, host in targets.items():
        try:
            info = metadata(_live(host))
            live[kind] = info["fingerprint"]
            rows.append(dict(info, source="endpoints", resource_id=kind,
                             certificate_type="TLS", trusted_objects=[kind]))
        except Exception:
            errors[kind] = "TLS_UNVERIFIED"
    adapters = None
    collection = []
    configurations = {}
    for source in ("operations", "nsx", "sddc"):
        if component and component != source:
            continue
        try:
            if source == "sddc":
                if urlsplit(settings.sddc_url).scheme != "https":
                    raise ValueError
                client = SddcApiClient(settings.sddc_url, settings.sddc_username,
                                       settings.sddc_password, verify_tls=True)
                for item in get(client, "/v1/sddc-manager/trusted-certificates")["elements"]:
                    cert = x509.load_pem_x509_certificate(item["certificate"].encode())
                    rows.append(dict(metadata(cert), source=source, resource_id=item["alias"],
                                     certificate_type="TRUST_STORE", trusted_objects=None))
                continue
            url = settings.nsx_url if source == "nsx" else settings.base_url
            if any(urlsplit(u).scheme != "https" for u in (url, settings.token_url)):
                raise ValueError
            if source == "operations":
                client = VcfApiClient(url, exchange_token(operations_settings(settings)), verify_tls=True)
                entries = get(client, "/suite-api/api/certificate")["certificates"]
                rows.extend(operations_entry(item) for item in entries)
                instances = get(client, "/suite-api/api/adapters")["adapterInstancesInfoDto"]
                adapters = len(instances)
                for instance in instances:
                    config = {k: instance.get(k) for k in ("resourceKey", "collectorId", "monitoringInterval", "id")}
                    configurations[instance["id"]] = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
                    kind = instance["resourceKey"]["adapterKindKey"]
                    if kind in {"VCFAutomation", "VcfAdapter", "VMWARE", "NSXTAdapter"}:
                        ident = str(UUID(instance["id"]))
                        resource = get(client, "/suite-api/api/resources/" + ident)
                        states = resource["resourceStatusStates"]
                        collection.append(dict(kind=kind, id=ident,
                                               states=sorted((x["resourceState"], x["resourceStatus"])
                                                             for x in states)))
            else:
                client = NsxApiClient(url, lambda: exchange_token(settings), verify_tls=True)
                records, checks = nsx_entries(client, targets, live)
                rows.extend(records)
        except Exception:
            errors[source] = "INVENTORY_INCOMPLETE"
    if env.get("TRUST_CLEANUP_EXPIRED_ONLY", "true").lower() != "true":
        raise ValueError("Only expired-only trust policy is supported")
    grace = int(env.get("TRUST_CLEANUP_GRACE_DAYS", "7"))
    if not 0 <= grace <= 36500:
        raise ValueError("Invalid trust grace period")
    protected = set(env.get("TRUST_PROTECTED_SHA256", "").lower().split(","))
    classify(rows, live, datetime.now(timezone.utc), grace, protected)
    if component:
        rows = [r for r in rows if r["source"] == component]
    return dict(live=live, configurations=configurations, certificates=rows, compute_managers=checks, errors=errors,
                adapter_count=adapters, collection=collection, mode="AUDIT_ONLY", proposed_deletions=[],
                sync_blocked="NO_VERIFIED_RECOVERABLE_TRUST_UPDATE")


def resolve_check(managers, expected):
    if len(managers) != 1 or not re.fullmatch("[0-9a-f]{64}", expected):
        return "INCOMPLETE"
    manager = managers[0]
    if not re.fullmatch("[0-9a-f]{64}", manager.get("live") or ""):
        return "INCOMPLETE"
    if manager.get("resolve_check") != expected:
        return "IDENTITY_OR_CONFIGURATION_CHANGED"
    return "VERIFIED" if manager_action(manager) == "NO_CHANGE" else "UNRESOLVED"


def resolve_digest(manager):
    values = [manager[k] for k in ("manager_id", "configuration_sha256", "live")]
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


def manager_action(manager):
    if manager["comparison"] == "MISMATCH":
        return "REVIEW_IN_PLACE_RESOLVE"
    if (manager["comparison"] == "MATCH" and manager["registration"] == "REGISTERED"
            and manager["connection"] == "UP"):
        return "NO_CHANGE"
    return "CHECK_REGISTRATION_AND_IDENTITY"


def operations_settings(settings):
    return replace(settings, verify_tls=True,
                   api_token=settings.operations_api_token or settings.api_token)


def authorization(settings):
    result = dict(read="UNKNOWN", delete="UNKNOWN", certificate_import="UNKNOWN")
    try:
        secure = operations_settings(settings)
        if any(urlsplit(url).scheme != "https" for url in (secure.token_url, secure.base_url)):
            raise ValueError
        client = VcfApiClient(secure.base_url, exchange_token(secure), verify_tls=True)
        user = get(client, "/suite-api/api/auth/currentuser")
        result["role_count"] = len(user["roleNames"])
        inventory = get(client, "/suite-api/api/certificate")
        if not isinstance(inventory["certificates"], list):
            raise ValueError
        result["read"] = "VERIFIED"
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        result["error"] = {401: "AUTHENTICATION_REJECTED", 403: "ACCESS_DENIED"}.get(
            status, "PREFLIGHT_INCOMPLETE")
    return result


def cli(args, settings, env):
    if getattr(args, "compute_manager", False):
        from .compute_sync import command
        return command(args, settings, env)
    if args.operation == "archive":
        from .certificate_archive import discover, save
        try:
            if not (args.existing or args.directory or args.backup):
                raise ValueError("ARCHIVE_SOURCE_REQUIRED")
            found, rejected = discover(settings.output_dir, existing=args.existing,
                                       directories=args.directory, backups=args.backup)
            fingerprints = sorted(found) if args.dry_run else sorted(
                save(settings.output_dir, cert) for cert in found.values())
            print(json.dumps(dict(state="PLAN" if args.dry_run else "ARCHIVED",
                                  fingerprints=fingerprints, rejected=rejected), sort_keys=True))
            return 0
        except (OSError, ValueError, EOFError, tarfile.TarError):
            print(json.dumps({"state": "ARCHIVE_SOURCE_OR_WRITE_FAILED"}))
            return 1
    if args.operation == "authorization":
        result = authorization(settings)
        print(json.dumps(result, sort_keys=True))
        return int("error" in result)
    if args.operation == "cleanup" and (
            getattr(args,"self_reference",False) or not getattr(args,"fingerprint",None)):
        from . import cleanup
        try:
            if args.component not in (None,"operations"):
                raise ValueError
            if getattr(args,"reconcile",False):
                if getattr(args,"self_reference",False):
                    raise ValueError
                result = cleanup.run(settings,env,reconcile=True)
            else:
                result = (cleanup.self_reference(args,settings,env) if getattr(args,"self_reference",False)
                          else cleanup.run(settings,env,apply=args.apply))
        except Exception:
            result = {"state":"BLOCKED_OR_UNCERTAIN"}
        print(json.dumps(result,sort_keys=True))
        return int(result["state"] not in {"PLAN","DELETED","REFERENCED","NO_ELIGIBLE_CERTIFICATE",
                                           "VERIFY_PENDING","VERIFIED","NO_PENDING_VERIFICATION"})
    if getattr(args, "fingerprint", None):
        from .controlled import execute
        if args.apply or getattr(args,"reconcile",False):
            print(json.dumps({"state":"LEGACY_JOURNAL_READ_ONLY"}))
            return 1
        try:
            if args.component != "operations" or not args.recovery_pem:
                raise ValueError
            result = execute(args, settings, env)
        except Exception:
            result = {"state": "BLOCKED_OR_UNCERTAIN"}
        print(json.dumps(result, sort_keys=True))
        return int(args.apply or "plan" not in result)
    try:
        result = audit(settings, env, args.component)
    except Exception:
        print(json.dumps({"error": "TRUST_POLICY_OR_INVENTORY_INVALID"}))
        return 1
    from .controlled import read_prior, protection
    for row in result.get("certificates", []):
        if row.get("source") == "operations":
            try:
                prior = read_prior(settings, row["fingerprint"])
                if prior:
                    row.update(protection(prior, row) or dict(protected=True, eligible=False,
                                                            action="RETAIN", reason="JOURNAL_REVIEW"))
            except Exception:
                row.update(protected=True, eligible=False, action="RETAIN", reason="JOURNAL_UNAVAILABLE")
                result["errors"]["journal"] = "JOURNAL_UNAVAILABLE"
    if getattr(args, "expired", False):
        result["certificates"] = [r for r in result["certificates"] if r["expired"]]
    result["operation"] = args.operation
    if args.operation == "sync":
        for manager in result["compute_managers"]:
            manager["action"] = manager_action(manager)
            manager["resolve_check"] = resolve_digest(manager)
        if getattr(args, "verify_resolve", None) is not None:
            result["verification"] = ("INCOMPLETE" if result["errors"] else
                                      resolve_check(result["compute_managers"], args.verify_resolve))
            if result["verification"] != "VERIFIED":
                result["errors"]["resolve"] = result["verification"]
    blocked = getattr(args, "apply", False)
    if blocked:
        result["error"] = "APPLY_BLOCKED"
    print(json.dumps(result, indent=None if args.json else 2, sort_keys=True))
    return int(bool(result["errors"]) or blocked)


def summary(output):
    result = advisory_summary(output)
    if (output / ".trust-cleanup" / "state.json").exists():
        try:
            with _locked_state(output,".trust-cleanup") as fd:
                result["cleanup"] = _load(fd,lambda v: None,max_bytes=262144)
        except Exception:
            result["cleanup"] = {"state":"UNAVAILABLE"}
    return result


def advisory_summary(output):
    try:
        if not (output / ".trust" / "state.json").exists():
            return {}
        with _locked_state(output, ".trust") as fd:
            return _load(fd, validate_summary)
    except Exception:
        return {"error": "TRUST_STATE_UNAVAILABLE"}


def validate_summary(data):
    if data.get("schema") != 1 or not isinstance(data["counts"], dict):
        raise ValueError


def scheduled(settings, env, events):
    try:
        enabled = [env.get(key, default).lower() == "true" for key, default in
                   (("TRUST_AUDIT_ENABLED", "false"), ("TRUST_SYNC_ENABLED", "false"),
                    ("TRUST_CLEANUP_ENABLED", "false"))]
        if not any(enabled):
            return
        if enabled[2]:
            from .cleanup import run
            try:
                cleanup = run(settings,env,apply=True)
            except Exception:
                cleanup = {"state":"BLOCKED_OR_UNCERTAIN"}
            events.emit("VCF-7108", outcome=cleanup["state"], component="OPERATIONS",
                        fingerprint=cleanup.get("fingerprint"),
                        reasons=dict(Counter(row["reason"] for row in cleanup.get("certificates",[]))))
        if not any(enabled[:2]):
            return
        with _locked_state(settings.output_dir, ".trust") as fd:
            old = _load(fd, validate_summary)
            result = audit(settings, env)
            counts = Counter(flag for row in result["certificates"] for flag in row["flags"])
            counts["INCOMPLETE"] = len(result["errors"])
            counts["PROTECTED"] = sum(bool(r["expired"]) for r in result["certificates"])
            counts["MISMATCH"] = sum(m["comparison"] == "MISMATCH" for m in result["compute_managers"])
            counts["SYNC_REQUIRED"] = counts["MISMATCH"]
            counts["APPLY_BLOCKED"] = int(enabled[1])
            digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
            if old.get("digest") != digest or old.get("counts") != counts:
                for key, event in EVENTS.items():
                    if counts[key]:
                        events.emit(event, outcome=key, count=counts[key])
            _write(fd, dict(schema=1, counts=dict(counts), digest=digest,
                            checked=datetime.now(timezone.utc).isoformat(), mode="AUDIT_ONLY"))
    except Exception:
        try:
            events.emit(EVENTS["INCOMPLETE"], outcome="TRUST_AUDIT_FAILED")
        except Exception:
            pass  # A failed advisory sink must not change the renewal result.
