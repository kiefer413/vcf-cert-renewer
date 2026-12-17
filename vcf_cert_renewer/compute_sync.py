"""One reviewed, revision-bound NSX Compute Manager update. Never unregister."""
from dataclasses import replace
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit
from uuid import UUID

from .auth import exchange_token
from .nsx_client import NsxApiClient
from .scoped_renewal import _live, _fingerprint
from .sddc_install import _locked_state, _load, _write
from .trust import get, nsx_entries

PATH = "/api/v1/fabric/compute-managers"
KIND = "UsernamePasswordLoginCredential"
FIELDS = set("""id resource_type display_name description server origin_type create_service_account
set_as_oidc_provider access_level_for_oidc vpc_access_level reverse_proxy_https_port multi_nsx
certificate""".split())
READ_ONLY = set("""_create_time _create_user _last_modified_time _last_modified_user _system_owned
_protection _links _schema _self origin_properties""".split())


def digest(data):
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def writable(manager, host):
    keys = set(manager)
    if (keys - FIELDS - READ_ONLY - {"credential", "_revision", "tags"}
            or not FIELDS <= keys or manager["server"].lower() != host.lower()
            or manager["origin_type"] != "vCenter" or manager["resource_type"] != "ComputeManager"
            or manager.get("_system_owned", False) or manager.get("_protection") != "NOT_PROTECTED"
            or type(manager.get("_revision")) is not int or manager["_revision"] < 0
            or manager["create_service_account"] is not True
            or manager["credential"] != {"credential_type": KIND}
            or str(UUID(manager["id"])) != manager["id"]
            or set(manager["certificate"]) != {"type", "issued_by", "issued_to", "not_after"}
            or manager["certificate"]["type"] != "CA_CERTIFICATE"):
        raise ValueError("UNSUPPORTED_MANAGER")
    return {k: manager[k] for k in keys & (FIELDS | {"tags", "_revision"})}


def observe(client, targets):
    host = targets["VCENTER"]
    live = _fingerprint(_live(host))
    _, checks = nsx_entries(client, targets, {"VCENTER": live})
    if len(checks) != 1 or checks[0]["comparison"] == "UNKNOWN":
        raise ValueError("AMBIGUOUS_MANAGER")
    check = checks[0]
    ident = check["manager_id"]
    manager = get(client, PATH + "/" + ident)
    payload = writable(manager, host)
    fields = {k: v for k, v in manager.items() if not k.startswith("_") and k not in
              {"credential", "certificate", "thumbprint"}}
    if sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest() != check["configuration_sha256"]:
        raise ValueError("INCONSISTENT_MANAGER")
    if payload["id"] != ident or get(client, PATH + "/thumbprint-hashing-algorithm").get(
            "hashing_algorithm_type") != "SHA256":
        raise ValueError("MANAGER_CHANGED")
    config = digest({k: v for k, v in payload.items() if k != "_revision"})
    return payload, dict(endpoint=client.base_url, manager=ident, configuration=config,
                         revision=payload["_revision"], registered=check["registered"], live=live,
                         registration=check["registration"], connection=check["connection"])


def validate(record):
    if (record["state"] not in {"SUBMITTING", "PENDING", "REJECTED", "VERIFIED"}
            or record["plan"] != digest(record["before"])):
        raise ValueError("INVALID_INTENT")


def reconcile(fd, record, now):
    before = record["before"]
    stable = all(before[k] == now[k] for k in ("manager", "endpoint", "configuration", "live"))
    healthy = now["registration"] == "REGISTERED" and now["connection"] == "UP"
    if (stable and healthy and now["registered"] == before["live"]
            and now["revision"] > before["revision"]):
        record["state"] = "VERIFIED"
    elif record["state"] != "REJECTED":
        record["state"] = "PENDING"
    _write(fd, record)
    return dict(state=record["state"], status=record.get("status"), preserved=stable)


def run(client, settings, targets, approval=None):
    if approval is None:
        _, current = observe(client, targets)
        return dict(current, plan=digest(current), state=action(current))
    if not settings.cm_enabled:
        raise ValueError("DISABLED")
    with _locked_state(settings.output_dir, ".compute-sync") as fd:
        record = _load(fd, validate)
        payload, current = observe(client, targets)
        if record and record["state"] != "VERIFIED":
            return reconcile(fd, record, current)
        if action(current) != "UPDATE":
            return dict(state=action(current))
        if (approval != digest(current) or not settings.cm_username or not settings.cm_password
                or (record and record["before"]["live"] == current["live"])):
            raise ValueError("REVIEW_REQUIRED")
        payload["credential"] = dict(credential_type=KIND, username=settings.cm_username,
                                     password=settings.cm_password,
                                     thumbprint=bytes.fromhex(current["live"]).hex(":").upper())
        record = dict(state="SUBMITTING", plan=approval, before=current)
        _write(fd, record)
        try:
            response = client._request("PUT", PATH + "/" + current["manager"], json=payload,
                                       allow_redirects=False)
            record["status"] = response.status_code
        except Exception as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if type(status) is int:
                record["status"] = status
                if status in {400, 401, 403, 404, 409, 412}:
                    record["state"] = "REJECTED"
        _write(fd, record)
        return reconcile(fd, record, observe(client, targets)[1])


def action(now):
    if now["registration"] != "REGISTERED":
        return "REVIEW_REQUIRED"
    if now["registered"] == now["live"]:
        return "NO_CHANGE" if now["connection"] == "UP" else "REVIEW_REQUIRED"
    return "UPDATE" if now["connection"] in {"UP", "DOWN"} else "REVIEW_REQUIRED"


def command(args, settings, env):
    from .monitoring import policy
    try:
        if (args.component != "nsx" or args.verify_resolve is not None
                or any(urlsplit(url).scheme != "https" for url in (settings.nsx_url, settings.token_url))
                or (args.apply and not args.approved_plan)):
            raise ValueError
        targets, _ = policy(env)
        client = NsxApiClient(settings.nsx_url, lambda: exchange_token(replace(settings, verify_tls=True)),
                              verify_tls=True)
        result = run(client, settings, targets, args.approved_plan if args.apply else None)
    except Exception:
        result = {"state": "BLOCKED_OR_UNCERTAIN"}
    print(json.dumps(result, sort_keys=True))
    return int(result["state"] not in {"VERIFIED", "NO_CHANGE", "UPDATE"})


def scheduled_sync(settings, targets):
    """Use the same revision-bound provider and durable lock as manual apply."""
    try:
        if (not settings.cm_enabled or not settings.cm_username or not settings.cm_password
                or any(urlsplit(url).scheme != "https" for url in (settings.nsx_url, settings.token_url))):
            return "COMPUTE_MANAGER_CONFIGURATION_REQUIRED"
        client = NsxApiClient(settings.nsx_url, lambda: exchange_token(replace(settings, verify_tls=True)),
                              verify_tls=True, timeout_seconds=settings.timeout_seconds)
        plan = run(client, settings, targets)
        # Reconcile a pending submission even when the new certificate now matches.
        return run(client, settings, targets, plan["plan"])["state"]
    except Exception:
        return "COMPUTE_MANAGER_BLOCKED_OR_UNCERTAIN"
