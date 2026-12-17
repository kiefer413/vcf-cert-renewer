"""Operations certificate cleanup with durable per-attempt reconciliation."""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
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
        config = {k:adapter.get(k) for k in ("resourceKey","collectorId","monitoringInterval","credentialInstanceId","physicalDatacenterId")}
        data["configurations"][ident]=sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()
        data["collection"].append(dict(id=ident,states=states))
        interval = adapter.get("monitoringInterval")
        heartbeat, collected = adapter.get("lastHeartbeat"), adapter.get("lastCollected")
        if (type(interval) is not int or not 1 <= interval <= 1440
                or type(heartbeat) is not int or heartbeat <= 0
                or (collected is not None and type(collected) is not int)):
            raise ValueError("INCOMPLETE_COLLECTION_TELEMETRY")
        intervals.append(interval)
        data["activity"][ident] = [heartbeat,collected]
    data["interval_seconds"] = max(intervals)*60
    data["active_alerts"] = active_alerts(client)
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
    if not timedelta(days=7) <= grace <= timedelta(days=36500):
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
        evidence = None
        if expired and env.get("TRUST_CLEANUP_DIAGNOSTIC"):
            try:
                evidence = diagnostic(env, fp, appliance=urlsplit(settings.base_url).hostname)
                status = evidence["classification"]
                if status == "INCONSISTENT":
                    reason = "DEPENDENCY_UNKNOWN"
                elif any(ref["type"] == "ADAPTER_INSTANCE" for ref in evidence["references"]):
                    reason = "ADAPTER_TRUST_ANCHOR"
                elif status == "CONSUMERS":
                    reason = "KNOWN_CONSUMER"
                elif status == "SELF_REFERENCE" and reason == "ELIGIBLE":
                    reason = "SELF_REFERENCE"
            except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
                if reason == "ELIGIBLE":
                    reason = "DEPENDENCY_UNKNOWN"
        elif reason == "ELIGIBLE":
            reason = "DEPENDENCY_UNKNOWN"
        result.append(dict(fingerprint=fp, expires=row["not_after"], expired=expired,
                           grace_eligible=now >= datetime.fromisoformat(row["not_after"]) + grace,
                           ca=info["basic_constraints"]["ca"] if info and info["fingerprint"]==fp and info["basic_constraints"] else None,
                           x509=info, dependency_diagnostic=evidence,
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
        for directory in [".sddc-install", *(".renew-"+r.lower() for r in sorted(ROLES)), ".compute-sync"]:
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


def submit(settings, env, fp, before, fd, *, force=False, recheck=None, verification=None):
    settings = operations_settings(settings)
    client = VcfApiClient(settings.base_url, exchange_token(settings), verify_tls=True)
    state = dict(schema=1,state="SUBMITTING",fingerprint=fp,force=force,before=before,
                 started=datetime.now(timezone.utc).isoformat())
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
        return {"state":"PLAN", "certificates":plan(settings,env,observe(settings,env))}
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
            result={"state":"NO_ELIGIBLE_CERTIFICATE","certificates":rows}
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
                        evidence = diagnostic(env,candidate,appliance=urlsplit(settings.base_url).hostname)
                        if evidence["classification"]!="NONE":
                            raise ValueError("DEPENDENCY_EVIDENCE_CHANGED")
                    result["state"]=submit(settings,env,candidate,before,journal,
                                           recheck=recheck,verification=telemetry(observation))
                    result["fingerprint"]=candidate
            _write(fd,result)
            return result


def name_for(fp):
    return ".trust-cleanup-attempt-"+fp


def diagnostic(env, fp, *, appliance=None):
    """Optional operator-owned read-only diagnostic, with a pinned contract."""
    command=Path(env["TRUST_CLEANUP_DIAGNOSTIC"])
    if not command.is_absolute():
        raise ValueError("DIAGNOSTIC_PATH_REQUIRED")
    response=subprocess.run([str(command),fp],check=True,capture_output=True,timeout=20,
                            env={"PATH":"/usr/bin:/bin"})
    if len(response.stdout)>8192:
        raise ValueError("DIAGNOSTIC_TOO_LARGE")
    evidence=json.loads(response.stdout)
    if appliance is not None:
        return validate_dependency(evidence, fp, appliance)
    expected=dict(schema=1,product="9.1.2.0",build=25946717,fingerprint=fp,
                  references=[{"type":"CERTIFICATE_AUTHORITY","id":fp}],adapter_count=0,other_consumers=0)
    if any(type(evidence.get(key)) is not int for key in ("schema","build","adapter_count","other_consumers")):
        raise ValueError("DEPENDENCY_EVIDENCE_INVALID")
    stamp=datetime.fromisoformat(evidence.pop("observed_at"))
    if evidence!=expected or not timedelta()<=datetime.now(timezone.utc)-stamp<=timedelta(seconds=30):
        raise ValueError("DEPENDENCY_EVIDENCE_INVALID")
    return evidence


def validate_dependency(evidence, fp, appliance):
    from .operations_dependencies import PRODUCT, BUILD, TYPES
    from uuid import UUID
    expected = {"schema":2,"product":PRODUCT,"build":BUILD,"appliance":appliance,"fingerprint":fp}
    required = expected.keys() | {"references","adapters","adapter_count","other_consumers","classification","observed_at"}
    if set(evidence)!=required or any(evidence[k]!=v or type(evidence[k]) is not type(v) for k,v in expected.items()):
        raise ValueError("DEPENDENCY_EVIDENCE_INVALID")
    stamp = datetime.fromisoformat(evidence["observed_at"])
    if not timedelta() <= datetime.now(timezone.utc)-stamp <= timedelta(seconds=30):
        raise ValueError("STALE_DEPENDENCY_EVIDENCE")
    refs, adapters = evidence["references"], evidence["adapters"]
    if not isinstance(refs,list) or not isinstance(adapters,list):
        raise ValueError("INVALID_DEPENDENCY_LIST")
    for item in refs:
        if set(item)!={"type","id"} or item["type"] not in TYPES or not re.fullmatch(r"[ -~]{1,256}",item["id"]):
            raise ValueError("INVALID_REFERENCE")
    for item in adapters:
        if (set(item)!={"id","name","fingerprints"} or str(UUID(item["id"]))!=item["id"]
                or not isinstance(item["name"],str) or not isinstance(item["fingerprints"],list)):
            raise ValueError("INVALID_ADAPTER")
    other = evidence["other_consumers"]
    if (type(evidence["adapter_count"]) is not int or evidence["adapter_count"]!=len(adapters)
            or type(other) is not int or other<0):
        raise ValueError("DEPENDENCY_COUNTS_INVALID")
    associated = {item["id"] for item in adapters}
    consistent = associated=={r["id"] for r in refs if r["type"]=="ADAPTER_INSTANCE"}
    consistent &= len(associated)==len(adapters) and len({(r["type"],r["id"]) for r in refs})==len(refs)
    self_ref = {"type":"CERTIFICATE_AUTHORITY","id":fp}
    if other < sum(r["type"]!="ADAPTER_INSTANCE" and r!=self_ref for r in refs):
        raise ValueError("DEPENDENCY_COUNTS_INVALID")
    classification = ("INCONSISTENT" if not consistent else "CONSUMERS" if other or adapters else
                      "SELF_REFERENCE" if refs==[self_ref] else "NONE")
    if evidence["classification"]!=classification:
        raise ValueError("DEPENDENCY_CLASSIFICATION_INVALID")
    return evidence


def self_proof(env, fp, settings):
    evidence = diagnostic(env,fp,appliance=urlsplit(settings.base_url).hostname)
    if evidence["classification"]!="SELF_REFERENCE":
        raise ValueError("SELF_REFERENCE_NOT_VERIFIED")
    return {key:value for key,value in evidence.items() if key!="observed_at"}


def self_reference(args, settings, env):
    if not enabled(env,"TRUST_CLEANUP_SELF_REFERENCES_ENABLED") or not HEX.fullmatch(args.fingerprint or ""):
        raise ValueError("SELF_REFERENCE_DISABLED_OR_INVALID")
    fp=args.fingerprint
    with ExitStack() as stack:
        if args.apply:
            stack.enter_context(_locked_state(settings.output_dir,".trust-cleanup"))
            stack.enter_context(mutation_locks(settings.output_dir))
        observation=observe(settings,env)
        rows=plan(settings,env,observation)
        if not any(r["fingerprint"]==fp and r["reason"]=="SELF_REFERENCE" for r in rows):
            raise ValueError("PROTECTED")
        before=stable(observation)
        proof=self_proof(env,fp,settings)
        digest=sha256(json.dumps([settings.base_url,before,proof],sort_keys=True).encode()).hexdigest()
        if not args.apply:
            return dict(state="REVIEW_REQUIRED",plan=digest,fingerprint=fp)
        if args.approved_plan!=digest or args.reviewed_empty!=fp:
            raise ValueError("APPROVAL_REQUIRED")
        if reconcile_pending(settings.output_dir,observation) not in {None,"VERIFIED"}:
            raise ValueError("MUTATION_UNRESOLVED")
        stack.enter_context(_locked_state(settings.output_dir,".trust-delete-"+fp))
        from .controlled import read_prior
        if read_prior(settings,fp):
            raise ValueError("HISTORICAL_JOURNAL")
        fd=stack.enter_context(_locked_state(settings.output_dir,name_for(fp)))
        if _load(fd,validate,max_bytes=LIMIT):
            raise ValueError("DUPLICATE_INTENT")
        def recheck():
            if stable(observe(settings,env)) != before:
                raise ValueError("PREDELETE_SNAPSHOT_CHANGED")
            if self_proof(env,fp,settings)!=proof:
                raise ValueError("DEPENDENCY_EVIDENCE_CHANGED")
        return dict(state=submit(settings,env,fp,before,fd,force=True,recheck=recheck,
                                 verification=telemetry(observation)),fingerprint=fp)
