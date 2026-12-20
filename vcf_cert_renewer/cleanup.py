"""Operations certificate cleanup with durable per-attempt reconciliation."""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from cryptography import x509

from .controlled import decision, PATH
from .sddc_install import _load, _locked_state, _write
from .trust import audit, get, exchange_token, metadata, operations_settings, VcfApiClient

HEX = re.compile("[0-9a-f]{64}")
LIMIT = 262144


def enabled(env, key):
    return env.get(key, "false").strip().lower() == "true"


def classify(row, live, cert, now, grace, protected):
    fp = row["fingerprint"]
    expiry = datetime.fromisoformat(row["not_after"])
    if fp in live.values() or fp in protected or "ADMIN_PROTECTED" in row.get("flags", ()):
        return "PROTECTED"
    if expiry > now:
        return "VALID"
    if now < expiry + grace:
        return "GRACE_PERIOD"
    if row.get("dependencies") or row.get("trusted_objects"):
        return "KNOWN_CONSUMER"
    if cert is None:
        return "X509_UNAVAILABLE"
    if (cert["fingerprint"] != fp or cert["not_after"] != row["not_after"]
            or cert["subject"] != row["subject"] or cert["basic_constraints"] is None):
        return "X509_UNVERIFIED"
    if cert["basic_constraints"]["ca"] or "key_cert_sign" in (cert["key_usage"] or ()):
        return "CA"
    if "INTERNAL" in row.get("flags", ()):
        return "PROTECTED"
    return "ELIGIBLE"


def material(settings, env, rows):
    from .certificate_archive import load, certificates, read_file, fingerprint
    directory = env.get("TRUST_CLEANUP_CERTIFICATE_DIR")
    result = {}
    for fp in rows:
        try:
            cert = load(settings.output_dir, fp)
        except FileNotFoundError:
            if not directory:
                continue
            try:
                matches = certificates(read_file(Path(directory) / (fp + ".pem")))
                if len(matches) != 1 or fingerprint(matches[0]) != fp:
                    continue
                cert = matches[0]
            except (OSError, ValueError):
                continue
        except (OSError, ValueError):
            continue
        result[fp] = metadata(cert)
    return result


def observe(settings, env):
    from .monitoring import policy
    from .scoped_renewal import ROLES
    targets, _ = policy(env)
    if (set(targets) != ROLES or urlsplit(settings.base_url).hostname != targets["OPERATIONS"]
            or env.get("TRUST_CLEANUP_EXPIRED_ONLY", "true").lower() != "true"):
        raise ValueError("INCOMPLETE_TARGET_POLICY")
    data = audit(settings, env, "operations")
    rows = {r["fingerprint"]: r for r in data["certificates"]}
    if (data["errors"] or len(rows) != len(data["certificates"])
            or not all(HEX.fullmatch(fp) for fp in rows) or set(data["live"]) != ROLES
            or not data["adapter_count"] or len(data["configurations"]) != data["adapter_count"]):
        raise ValueError("INCOMPLETE_INVENTORY")
    client = VcfApiClient(settings.base_url, exchange_token(operations_settings(settings)), verify_tls=True)
    adapters = get(client, "/suite-api/api/adapters")["adapterInstancesInfoDto"]
    from uuid import UUID
    if {a["id"] for a in adapters} != set(data["configurations"]) or len(adapters)!=data["adapter_count"]:
        raise ValueError("ADAPTER_INVENTORY_CHANGED")
    data["collection"] = []
    data["activity"] = {}
    intervals = []
    for adapter in adapters:
        ident = str(UUID(adapter["id"]))
        resource = get(client,"/suite-api/api/resources/"+ident)
        states = sorted((str(x.get("resourceState")),str(x.get("resourceStatus"))) for x in resource["resourceStatusStates"])
        config = {k:adapter.get(k) for k in ("resourceKey","collectorId","collectorGroupId","monitoringInterval","monitoringIntervalSeconds","credentialInstanceId","physicalDatacenterId","description")}
        data["configurations"][ident]=sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()
        data["collection"].append(dict(id=ident,states=states))
        interval = adapter.get("monitoringInterval")
        interval_part = adapter.get("monitoringIntervalSeconds") or 0
        heartbeat, collected = adapter.get("lastHeartbeat"), adapter.get("lastCollected")
        if (type(interval) is not int or not 1 <= interval <= 1440
                or type(interval_part) is not int or not 0 <= interval_part < 60
                or type(heartbeat) is not int or heartbeat <= 0
                or (collected is not None and type(collected) is not int)):
            raise ValueError("INCOMPLETE_COLLECTION_TELEMETRY")
        intervals.append(interval * 60 + interval_part)
        data["activity"][ident] = [heartbeat,collected]
    data["interval_seconds"] = max(intervals)
    data["active_alerts"] = active_alerts(client)
    data["validation_setting"] = standard_validation(client)
    data["observed_at"] = datetime.now(timezone.utc).isoformat()
    return rows, data


def active_alerts(client):
    alerts = set()
    seen = set()
    total = None
    for page in range(20):
        data = get(client, f"/suite-api/api/alerts?page={page}&pageSize=1000")
        info = data["pageInfo"]
        count = info["totalCount"]
        if (type(count) is not int or not 0 <= count <= 20000 or info["page"] != page
                or info["pageSize"] != 1000 or (total is not None and count != total)):
            raise ValueError("INCOMPLETE_ALERT_INVENTORY")
        total = count
        for alert in data["alerts"]:
            ident = alert["alertId"]
            if ident in seen:
                raise ValueError("DUPLICATE_ALERT")
            seen.add(ident)
            if alert["status"] == "ACTIVE":
                alerts.add(ident)
        if len(seen) == total:
            return sorted(alerts)
    raise ValueError("INCOMPLETE_ALERT_INVENTORY")


def plan(settings, env, observation, *, as_of=None):
    from .controlled import read_prior
    rows, data = observation
    now = as_of if as_of is not None else datetime.now(timezone.utc)
    grace = timedelta(days=int(env.get("TRUST_CLEANUP_GRACE_DAYS", "7")))
    if not timedelta() <= grace <= timedelta(days=36500):
        raise ValueError("INVALID_GRACE")
    protected = set(filter(None, env.get("TRUST_PROTECTED_SHA256", "").lower().split(",")))
    if any(not HEX.fullmatch(fp) for fp in protected):
        raise ValueError("INVALID_PROTECTED_FINGERPRINT")
    certs = material(settings, env, rows)
    result = []
    for fp, row in sorted(rows.items()):
        expired = datetime.fromisoformat(row["not_after"]) <= now
        info = certs.get(fp)
        reason = classify(row, data["live"], info, now, grace, protected)
        if read_prior(settings, fp) or (settings.output_dir / (".trust-delete-b34-"+fp) / "state.json").exists():
            reason = "HISTORICAL_JOURNAL"
        result.append(dict(fingerprint=fp, expires=row["not_after"], expired=expired,
                           grace_eligible=now >= datetime.fromisoformat(row["not_after"]) + grace,
                           ca=info["basic_constraints"]["ca"] if info and info["fingerprint"]==fp and info["basic_constraints"] else None,
                           x509=info, dependency_check="SERVER_FORCE_FALSE",
                           active_endpoint=fp in data["live"].values(),
                           known_dependencies=row.get("dependencies", []), trusted_objects=row.get("trusted_objects"),
                           action="DELETE_FORCE_FALSE" if reason=="ELIGIBLE" else
                           "REVIEW_SELF_REFERENCE" if reason=="SELF_REFERENCE" else "RETAIN", reason=reason))
    return result


def stable(observation):
    rows, data = observation
    return dict(inventory=sorted(rows), live=data["live"], config=data["configurations"],
                collection=sorted(data["collection"],key=lambda r:r["id"]))


@contextmanager
def mutation_locks(output):
    from .scoped_renewal import ROLES
    with ExitStack() as stack:
        for directory in [".sddc-install", *(".renew-"+r.lower() for r in sorted(ROLES))]:
            fd = stack.enter_context(_locked_state(output, directory))
            prior = _load(fd, lambda v: None, max_bytes=LIMIT)
            if prior and prior.get("state") not in {"INSTALLED","VERIFIED","PREPARED"}:
                raise ValueError("MUTATION_UNRESOLVED")
        yield


def validate(record):
    if (record.get("schema") != 1 or record.get("state") not in
            {"SUBMITTING", "REVIEW_REQUIRED", "DELETED", "REFERENCED", "VERIFY_PENDING", "VERIFIED"}
            or not HEX.fullmatch(record.get("fingerprint", ""))):
        raise ValueError("INVALID_CLEANUP_JOURNAL")


def telemetry(observation):
    data = observation[1]
    return {key:data[key] for key in ("activity","interval_seconds","active_alerts","observed_at")}


def reconcile_observation(record, observation):
    """Advance acknowledged deletes through two health checks. Never send a request."""
    if record.get("decision") != "ACCEPTED" or record.get("http_status") != 204:
        return
    before = record["before"]
    expected = dict(before, inventory=[fp for fp in before["inventory"] if fp != record["fingerprint"]])
    actual = stable(observation)
    sample = telemetry(observation)
    initial = record["verification_baseline"]
    prior = record.get("verification_sample")
    if actual != expected or set(sample["active_alerts"]) - set(initial["active_alerts"]):
        record.update(state="REVIEW_REQUIRED",verification_blocked=True,after=actual)
        return
    record.update(state="VERIFY_PENDING", after=actual)
    if prior is None:
        record["verification_sample"] = sample
        return
    elapsed = (datetime.fromisoformat(sample["observed_at"])-datetime.fromisoformat(prior["observed_at"])).total_seconds()
    if elapsed < max(initial["interval_seconds"],sample["interval_seconds"]):
        return
    for ident,(heartbeat,collected) in prior["activity"].items():
        new_heartbeat,new_collected = sample["activity"][ident]
        if new_heartbeat <= heartbeat or (collected and (not new_collected or new_collected <= collected)):
            record.update(state="REVIEW_REQUIRED",verification_blocked=True)
            return
    checks = record.setdefault("verified_intervals",[])
    checks.append(sample["observed_at"])
    record["verification_sample"] = sample
    if len(checks) == 2:
        record["state"] = "VERIFIED"


def reconcile_pending(output, observation):
    verified = False
    for path in sorted(output.glob(".trust-cleanup-attempt-*/state.json")):
        with _locked_state(output,path.parent.name) as journal:
            prior = _load(journal,validate,max_bytes=LIMIT)
            if prior["state"] in {"VERIFY_PENDING","REVIEW_REQUIRED"} and (
                    prior.get("http_status")==204 and prior.get("verification_baseline")
                    and not prior.get("verification_blocked")):
                reconcile_observation(prior,observation)
                _write(journal,prior)
                verified |= prior["state"] == "VERIFIED"
            if prior["state"] not in {"DELETED","REFERENCED","VERIFIED"}:
                return prior["state"]
            if prior["state"] in {"DELETED","VERIFIED"} and prior["fingerprint"] in observation[0]:
                return "REVIEW_REQUIRED"
    return "VERIFIED" if verified else None


def submit(settings, env, fp, before, fd, *, force=False, recheck=None, verification=None, approval=None):
    settings = operations_settings(settings)
    client = VcfApiClient(settings.base_url, exchange_token(settings), verify_tls=True)
    state = dict(schema=1,state="SUBMITTING",fingerprint=fp,force=force,before=before,
                 started=datetime.now(timezone.utc).isoformat())
    if force and approval is None:
        raise ValueError("INDIVIDUAL_APPROVAL_REQUIRED")
    if approval is not None:
        state["approval"] = approval
    if verification is not None:
        state["verification_baseline"] = verification
    if recheck is not None:
        recheck()
    _write(fd,state)
    try:
        response = client.session.delete(settings.base_url.rstrip("/")+PATH, params={"thumbprint":fp,"force":str(force).lower()},
                                         verify=True,timeout=settings.timeout_seconds,allow_redirects=False)
        state.update(http_status=response.status_code,decision=decision(response))
    except Exception:
        state["decision"]="UNKNOWN"
    state["state"]="REVIEW_REQUIRED"
    _write(fd,state)
    try:
        observation=observe(settings,env)
        after=stable(observation)
    except Exception:
        return state["state"]
    expected=dict(before,inventory=[v for v in before["inventory"] if v!=fp])
    if state["decision"]=="ACCEPTED" and after==expected:
        if verification is None:
            state["state"]="DELETED"
        else:
            reconcile_observation(state,observation)
    elif state["decision"]=="CERTIFICATE_REFERENCED" and after==before:
        state["state"]="REFERENCED"
    if state["state"]=="REVIEW_REQUIRED":
        state["verification_blocked"] = True
    state["after"]=after
    _write(fd,state)
    return state["state"]


def run(settings, env, *, apply=False, reconcile=False):
    if reconcile:
        with _locked_state(settings.output_dir,".trust-cleanup") as fd:
            with mutation_locks(settings.output_dir):
                observation = observe(settings,env)
                outcome = reconcile_pending(settings.output_dir,observation)
                summary = {"state":outcome or "NO_PENDING_VERIFICATION",
                           "certificates":plan(settings,env,observation)}
                _write(fd,summary)
                return summary
    if not apply:
        observation = observe(settings, env)
        return {"state":"PLAN", "validation_setting":observation[1].get("validation_setting"),
                "certificates":plan(settings,env,observation)}
    if not enabled(env,"TRUST_CLEANUP_ENABLED"):
        return {"state":"DISABLED"}
    with _locked_state(settings.output_dir,".trust-cleanup") as fd:
        with mutation_locks(settings.output_dir):
            observation=observe(settings,env)
            rows=plan(settings,env,observation)
            pending = reconcile_pending(settings.output_dir,observation)
            if pending:
                result={"state":pending,"certificates":rows}
                _write(fd,result)
                return result
            result={"state":"NO_ELIGIBLE_CERTIFICATE","certificates":rows,
                    "validation_setting":observation[1].get("validation_setting")}
            for row in rows:
                fp=row["fingerprint"]
                name=".trust-cleanup-attempt-"+fp
                if (settings.output_dir/name/"state.json").exists():
                    row.update(action="RETAIN",reason="PREVIOUS_ATTEMPT")
                elif row["action"]=="DELETE_FORCE_FALSE" and result["state"]=="NO_ELIGIBLE_CERTIFICATE":
                    candidate=fp
                    result["state"]="CANDIDATE"
                elif row["action"]=="DELETE_FORCE_FALSE":
                    row.update(action="DEFER",reason="ONE_ATTEMPT_PER_RUN")
            if result["state"]=="CANDIDATE":
                with _locked_state(settings.output_dir,".trust-delete-"+candidate), \
                     _locked_state(settings.output_dir,name_for(candidate)) as journal:
                    from .controlled import read_prior
                    if read_prior(settings,candidate):
                        raise ValueError("HISTORICAL_JOURNAL")
                    if _load(journal,validate,max_bytes=LIMIT):
                        raise ValueError("DUPLICATE_INTENT")
                    before = stable(observation)
                    def recheck():
                        if stable(observe(settings,env)) != before:
                            raise ValueError("PREDELETE_SNAPSHOT_CHANGED")
                        fresh = observe(settings, env)
                        fresh_plan = plan(settings, env, fresh)
                        if (fresh[0].get(candidate) != observation[0].get(candidate)
                                or not any(row["fingerprint"] == candidate and row["action"] == "DELETE_FORCE_FALSE"
                                           for row in fresh_plan)):
                            raise ValueError("PREDELETE_ELIGIBILITY_CHANGED")
                    result["state"]=submit(settings,env,candidate,before,journal,
                                           recheck=recheck,verification=telemetry(observation))
                    result["fingerprint"]=candidate
            _write(fd,result)
            return result


def name_for(fp):
    return ".trust-cleanup-attempt-"+fp



VALIDATION_KEY = "ENABLE_CERTIFICATE_VALIDATION_STANDARD_WAY"


def standard_validation(client):
    """Report the documented prerequisite without changing a global setting."""
    result = get(client, "/suite-api/api/deployment/config/globalsettings/" + VALIDATION_KEY)
    if result.get("key") != VALIDATION_KEY or result.get("values") not in (["true"], ["false"]):
        raise ValueError("VALIDATION_SETTING_UNAVAILABLE")
    enabled = result["values"] == ["true"]
    return dict(key=VALIDATION_KEY, enabled=enabled,
                impact="STANDARD_VALIDATION_ENABLED" if enabled else
                "REPLACEMENT_REGISTRATION_MAY_REQUIRE_STANDARD_VALIDATION")


def referenced_plan(args, settings, env, observation):
    """Bind supported inventory/TLS evidence to explicit administrator attestations."""
    from .monitoring import policy
    fp = args.fingerprint or ""
    replacement = args.replacement_fingerprint or ""
    endpoint = (args.replacement_endpoint or "").lower().rstrip(".")
    objects = args.trusted_object or []
    if (not HEX.fullmatch(fp) or not HEX.fullmatch(replacement) or fp == replacement
            or not args.confirmed_replacement_trust or not objects
            or len(objects) > 100 or any(not re.fullmatch(r"[A-Za-z0-9._:/ -]{1,256}", item) for item in objects)):
        raise ValueError("REPLACEMENT_TRUST_CONFIRMATION_REQUIRED")
    targets, _ = policy(env)
    roles = [kind for kind, host in targets.items() if host.lower().rstrip(".") == endpoint]
    rows, data = observation
    if len(roles) != 1 or data["live"].get(roles[0]) != replacement:
        raise ValueError("REPLACEMENT_ENDPOINT_MISMATCH")
    if fp not in rows or replacement not in rows:
        raise ValueError("CERTIFICATE_INVENTORY_MISMATCH")
    certs = material(settings, env, {fp: rows[fp], replacement: rows[replacement]})
    now = datetime.now(timezone.utc)
    protected = set(filter(None, env.get("TRUST_PROTECTED_SHA256", "").lower().split(",")))
    if any(not HEX.fullmatch(value) for value in protected):
        raise ValueError("INVALID_PROTECTED_FINGERPRINT")
    # The administrator reviews referenced objects. Every identity/CA/expiry gate still applies.
    old = dict(rows[fp], dependencies=[], trusted_objects=[])
    reason = classify(old, data["live"], certs.get(fp), now, timedelta(), protected)
    if reason != "ELIGIBLE":
        raise ValueError("REFERENCED_CERTIFICATE_PROTECTED")
    current = certs.get(replacement)
    if (current is None or endpoint not in current["dns_sans"]
            or current["not_after"] != rows[replacement]["not_after"]
            or datetime.fromisoformat(current["not_after"]) <= now
            or datetime.fromisoformat(current["not_before"]) > now
            or current["basic_constraints"] is None or current["basic_constraints"]["ca"]):
        raise ValueError("REPLACEMENT_X509_UNVERIFIED")
    grace_days = int(env.get("TRUST_CLEANUP_GRACE_DAYS", "7"))
    if not 0 <= grace_days <= 36500:
        raise ValueError("INVALID_GRACE")
    deadline = datetime.fromisoformat(old["not_after"]) + timedelta(days=grace_days)
    if now < deadline and args.grace_exception != fp:
        raise ValueError("GRACE_EXCEPTION_REQUIRED")
    if (read_only_prior(settings, fp)
            or (settings.output_dir / (".trust-delete-b34-" + fp) / "state.json").exists()):
        raise ValueError("HISTORICAL_JOURNAL")
    proof = dict(fingerprint=fp, replacement_fingerprint=replacement, endpoint=endpoint,
                 replacement_trust_confirmed=True, trusted_objects=sorted(set(objects)),
                 grace_until=deadline.isoformat(), grace_exception=args.grace_exception,
                 inventory=rows, baseline=stable(observation),
                 validation_setting=data.get("validation_setting"))
    digest = sha256(json.dumps(proof, sort_keys=True).encode()).hexdigest()
    return proof, digest


def read_only_prior(settings, fp):
    from .controlled import read_prior
    return read_prior(settings, fp)


def referenced(args, settings, env):
    """One individually approved forced deletion. Never called by the scheduler."""
    with ExitStack() as stack:
        if args.apply:
            stack.enter_context(_locked_state(settings.output_dir, ".trust-cleanup"))
            stack.enter_context(mutation_locks(settings.output_dir))
        observation = observe(settings, env)
        proof, digest = referenced_plan(args, settings, env, observation)
        if not args.apply:
            return dict(state="PLAN", plan=digest, approval=proof,
                        notice="MANUAL_TRUST_CONFIRMATION_IS_NOT_COMPLETE_DEPENDENCY_DISCOVERY")
        if not args.yes or args.approved_plan != digest:
            raise ValueError("INDIVIDUAL_APPROVAL_REQUIRED")
        if reconcile_pending(settings.output_dir, observation) not in (None, "VERIFIED"):
            raise ValueError("MUTATION_UNRESOLVED")
        stack.enter_context(_locked_state(settings.output_dir, ".trust-delete-" + args.fingerprint))
        journal = stack.enter_context(_locked_state(settings.output_dir, name_for(args.fingerprint)))
        if _load(journal, validate, max_bytes=LIMIT):
            raise ValueError("DUPLICATE_INTENT")
        def recheck():
            fresh = observe(settings, env)
            _, fresh_digest = referenced_plan(args, settings, env, fresh)
            if fresh_digest != digest:
                raise ValueError("PREDELETE_SNAPSHOT_CHANGED")
        state = submit(settings, env, args.fingerprint, stable(observation), journal,
                       force=True, recheck=recheck, verification=telemetry(observation), approval=proof)
        return dict(state=state, fingerprint=args.fingerprint)
