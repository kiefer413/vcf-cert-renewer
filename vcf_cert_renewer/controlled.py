"""One reviewed Operations staging leaf, with durable single submission."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
import stat
import re
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .auth import exchange_token
from .client import VcfApiClient
from .scoped_renewal import _fingerprint, _live, _dns_sans, ROLES
from .sddc_install import _check_private, _locked_state, _load, _write
from .trust import audit, metadata, operations_settings

PATH = "/suite-api/api/certificate"


def snapshot(settings, env, fp, pem):
    if not re.fullmatch("[0-9a-f]{64}", fp):
        raise ValueError("INVALID_FINGERPRINT")
    cert = x509.load_pem_x509_certificate(pem)
    if cert.public_bytes(Encoding.PEM).strip() != pem.strip() or _fingerprint(cert) != fp:
        raise ValueError("RECOVERY_MISMATCH")
    info = metadata(cert)
    host = urlsplit(settings.base_url).hostname
    if (host not in info["dns_sans"] or sorted(info["dns_sans"]) != sorted(_dns_sans(_live(host))) or info["subject"] != "CN=" + host
            or "(STAGING)" not in info["issuer"] or "Let's Encrypt" not in info["issuer"]
            or info["basic_constraints"] != dict(ca=False, path_length=None)
            or info["key_usage"] is None or "key_cert_sign" in info["key_usage"]):
        raise ValueError("UNSUPPORTED_LEAF")
    data = audit(settings, env, "operations")
    from .monitoring import policy
    targets, _ = policy(env)
    if not settings.output_dir.is_dir() or set(targets) != ROLES or targets["OPERATIONS"] != host or data["errors"]:
        raise ValueError("INCOMPLETE_INVENTORY")
    inventory = {r["fingerprint"]: r for r in data["certificates"]}
    if len(inventory) != len(data["certificates"]) or fp not in inventory:
        raise ValueError("AMBIGUOUS_INVENTORY")
    row = inventory[fp]
    if (not row["expired"] or row["not_after"] != info["not_after"]
            or row["subject"] != info["subject"] or row["dependencies"]
            or row.get("trusted_objects") or set(row["flags"]) & {"ACTIVE", "ADMIN_PROTECTED", "CA", "INTERNAL"}):
        raise ValueError("PROTECTED")
    for folder in [*settings.output_dir.glob(".renew-*"), settings.output_dir / ".sddc-install"]:
        path = folder / "state.json"
        if path.exists() and json.loads(path.read_bytes()).get("state") != "INSTALLED":
            raise ValueError("PENDING_OPERATION")
    grace = max(7, int(env.get("TRUST_CLEANUP_GRACE_DAYS", "7")))
    deadline = datetime.fromisoformat(info["not_after"]) + timedelta(days=grace)
    if not data["adapter_count"] or len(data["configurations"]) != data["adapter_count"]:
        raise ValueError("INCOMPLETE_ADAPTERS")
    plan = dict(live=data["live"], configurations=data["configurations"], host=host, fingerprint=fp, inventory=inventory, collection=sorted(data["collection"], key=lambda item: item["id"]),
                adapters=data["adapter_count"], grace_until=deadline.isoformat())
    digest = sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    return digest, sorted(inventory), deadline


def execute(args, settings, env):
    from dataclasses import replace
    settings = replace(settings, verify_tls=True, nsx_verify_tls=True)
    fp = args.fingerprint
    if not re.fullmatch("[0-9a-f]{64}", fp):
        raise ValueError("INVALID_FINGERPRINT")
    if not args.apply:
        prior = read_prior(settings, fp)
        if prior:
            return reconcile(None, prior, settings, env)
        digest, _, deadline = snapshot(settings, env, fp, args.recovery_pem.read_bytes())
        return dict(state="REVIEW_REQUIRED", plan=digest, grace_until=deadline.isoformat(),
                    fingerprint=fp, dependencies="MANUAL_REVIEW_REQUIRED")
    with _locked_state(settings.output_dir, ".trust-delete-" + fp) as fd:
        prior = _load(fd, lambda value: validate(value, fp), max_bytes=65536)
        if prior:
            return reconcile(fd, prior, settings, env)
        pem = args.recovery_pem.read_bytes()
        digest, before, deadline = snapshot(settings, env, fp, pem)
        if args.approved_plan != digest or args.reviewed_empty != fp:
            raise ValueError("REVIEW_REQUIRED")
        if datetime.now(timezone.utc) < deadline and args.grace_exception != fp:
            raise ValueError("GRACE_PERIOD")
        client = VcfApiClient(settings.base_url, exchange_token(operations_settings(settings)), verify_tls=True)
        record = dict(state="SUBMITTING", fingerprint=fp, before=before, plan=digest,
                      pem=pem.decode("ascii"), host=settings.base_url)
        _write(fd, record)
        try:
            response = client.session.delete(settings.base_url.rstrip("/") + PATH,
                                             params={"thumbprint": fp, "force": "false"},
                                             verify=True, timeout=settings.timeout_seconds,
                                             allow_redirects=False)
            record["http_status"] = response.status_code
            record["decision"] = decision(response)
            if record["decision"] == "CERTIFICATE_REFERENCED":
                record["reference_types"] = reference_types(response.text)
                record["dependency_digest"] = dependency_digest([], None)
            request_id = response.headers.get("X-Request-ID")
            if isinstance(request_id, str) and re.fullmatch(r"[a-zA-Z0-9_-]{8,64}", request_id):
                record["request_id"] = request_id
        except Exception:
            record["state"] = "UNKNOWN"
        _write(fd, record)
        return reconcile(fd, record, settings, env)


REFERENCE_TYPES = {"ADAPTER_INSTANCE", "CERTIFICATE_AUTHORITY", "LDAP", "SMTP", "SSO",
                   "VIDM", "VIDB", "VCOPS", "CSP", "REST", "MPB"}


def reference_types(text):
    tail = text.lower().partition("there are objects that trust this certificate")[2]
    return sorted(REFERENCE_TYPES.intersection(re.findall(r"\b[A-Z_]+(?=\s*:)", tail.upper()))) or ["UNKNOWN"]


def dependency_digest(dependencies, objects):
    return sha256(json.dumps([sorted(dependencies), objects], sort_keys=True).encode()).hexdigest()


def read_prior(settings, fp):
    if not re.fullmatch("[0-9a-f]{64}", fp):
        raise ValueError("INVALID_FINGERPRINT")
    try:
        fd = os.open(settings.output_dir / (".trust-delete-" + fp), os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {}
    try:
        _check_private(fd, 0o700, stat.S_ISDIR)
        record = _load(fd, lambda value: validate(value, fp), max_bytes=65536)
        if record and record["host"] != settings.base_url:
            raise ValueError("HOST_CHANGED")
        return record
    finally:
        os.close(fd)


def protection(record, row):
    if record.get("http_status") != 403 or record.get("decision") != "CERTIFICATE_REFERENCED":
        return {}
    current = dependency_digest(row.get("dependencies", []), row.get("trusted_objects"))
    previous = record.get("dependency_digest")
    evidence = "UNKNOWN" if not previous else "UNCHANGED" if previous == current else "CHANGED_REVIEW_REQUIRED"
    types = sorted(REFERENCE_TYPES.intersection(record.get("reference_types", []))) or ["UNKNOWN"]
    return dict(reference_types=types, dependency_evidence=evidence, protected=True,
                eligible=False, action="RETAIN", reason="CERTIFICATE_REFERENCED")


def decision(response):
    if response.status_code == 401:
        return "AUTHENTICATION_REJECTED"
    if response.status_code == 403:
        if "there are objects that trust this certificate" in response.text.lower():
            return "CERTIFICATE_REFERENCED"
        return "FORBIDDEN_UNKNOWN"
    return "ACCEPTED" if response.status_code == 204 else "UNEXPECTED_RESPONSE"


def validate(record, fp):
    if record.get("fingerprint") != fp or fp not in record["before"]:
        raise ValueError("INVALID_INTENT")


def reconcile(fd, record, settings, env):
    if record["host"] != settings.base_url:
        raise ValueError("HOST_CHANGED")
    data = audit(settings, env, "operations")
    after = sorted(r["fingerprint"] for r in data["certificates"])
    expected = [v for v in record["before"] if v != record["fingerprint"]]
    state = "REVIEW_REQUIRED"
    if record.get("http_status") in (401, 403):
        if not data["errors"] and after == record["before"]:
            state = "REJECTED_INVENTORY_UNCHANGED"
    elif not data["errors"] and after == expected:
        state = "REMOVED_HEALTH_PENDING"
    record.update(state=state, after=after)
    if fd is not None:
        _write(fd, record)
    result = {k: record.get(k) for k in ("state", "fingerprint", "http_status", "decision", "request_id")}
    if state == "REJECTED_INVENTORY_UNCHANGED":
        row = next(r for r in data["certificates"] if r["fingerprint"] == record["fingerprint"])
        result.update(protection(record, row))
    return result
