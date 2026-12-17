import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vcf_cert_renewer import cleanup
from vcf_cert_renewer.config import Settings

FP = "a"*64
NOW = datetime(2026,12,15,tzinfo=timezone.utc)


@pytest.mark.parametrize("days,options,reason", [
    (-1,{},"VALID"), (6,{},"GRACE_PERIOD"), (7,{},"ELIGIBLE"),
    (8,{"live":{"VCENTER":FP}},"PROTECTED"),
    (8,{"protected":{FP}},"PROTECTED"),
    (8,{"ca":True},"CA"), (8,{"usage":["key_cert_sign"]},"CA"),
    (8,{"deps":["adapter"]},"KNOWN_CONSUMER"),
    (8,{"missing":True},"X509_UNAVAILABLE")])
def test_policy(days, options, reason):
    expiry=(NOW-timedelta(days=days)).isoformat()
    row=dict(fingerprint=FP,not_after=expiry,subject="CN=old",dependencies=options.get("deps",[]))
    cert=dict(row,basic_constraints={"ca":options.get("ca",False)},key_usage=options.get("usage"))
    assert cleanup.classify(row,options.get("live",{}),None if options.get("missing") else cert,
                            NOW,timedelta(days=7),options.get("protected",set()))==reason


@pytest.mark.parametrize("status,body,missing,change,expected",[
    (204,"",True,False,"DELETED"),
    (204,"",True,True,"REVIEW_REQUIRED"),
    (403,"There are objects that trust this certificate",False,False,"REFERENCED"),
    (403,"denied",False,False,"REVIEW_REQUIRED"),
    (None,"",False,False,"REVIEW_REQUIRED")])
def test_submission(monkeypatch,tmp_path,status,body,missing,change,expected):
    settings=Settings.load(environ={"OUTPUT_DIR":str(tmp_path)})
    monkeypatch.setattr(cleanup,"exchange_token",lambda s:"synthetic")
    client=Mock()
    monkeypatch.setattr(cleanup,"VcfApiClient",lambda *args,**kwargs:client)
    if status is None:
        client.session.delete.side_effect=TimeoutError
    else:
        client.session.delete.return_value=SimpleNamespace(status_code=status,text=body)
    data=dict(live={},configurations={"id":"original"},collection=[])
    before=cleanup.stable(({FP:{}},data))
    after=dict(data,configurations={"id":"changed"}) if change else data
    monkeypatch.setattr(cleanup,"observe",lambda *a:({} if missing else {FP:{}},after))
    with cleanup._locked_state(tmp_path,cleanup.name_for(FP)) as fd:
        assert cleanup.submit(settings,{},FP,before,fd)==expected
        assert cleanup._load(fd,cleanup.validate)["state"]==expected
    client.session.delete.assert_called_once()
    assert client.session.delete.call_args.kwargs["params"]["force"]=="false"


@pytest.mark.parametrize("change", [None,"schema","adapter_count","references"])
def test_diagnostic(monkeypatch,change):
    document=dict(schema=1,product="9.1.2.0",build=25946717,fingerprint=FP,
                  references=[{"type":"CERTIFICATE_AUTHORITY","id":FP}],adapter_count=0,other_consumers=0,
                  observed_at=datetime.now(timezone.utc).isoformat())
    if change:
        document[change]=2
    monkeypatch.setattr(cleanup.subprocess,"run",lambda *a,**k:SimpleNamespace(stdout=json.dumps(document).encode()))
    if change:
        with pytest.raises(ValueError):
            cleanup.diagnostic({"TRUST_CLEANUP_DIAGNOSTIC":"/opt/diagnostic"},FP)
    else:
        assert cleanup.diagnostic({"TRUST_CLEANUP_DIAGNOSTIC":"/opt/diagnostic"},FP)["references"][0]["id"]==FP


def test_disabled_and_lock_isolation(tmp_path):
    settings=Settings.load(environ={"OUTPUT_DIR":str(tmp_path)})
    assert cleanup.run(settings,{},apply=True)=={"state":"DISABLED"}
    with cleanup._locked_state(tmp_path,".renew-operations"):
        with pytest.raises(Exception,match="ACTIVE"):
            with cleanup.mutation_locks(tmp_path):
                pytest.fail("overlapping operation")


def test_historical_absent_leaf_does_not_block_and_unknown_stops(monkeypatch,tmp_path):
    settings=Settings.load(environ={"OUTPUT_DIR":str(tmp_path)})
    old=tmp_path/(".trust-delete-b34-"+"b"*64)
    old.mkdir()
    (old/"state.json").write_text('{"state":"VERIFIED"}')
    env={"TRUST_CLEANUP_ENABLED":"true"}
    data=dict(live={},configurations={"id":"original"},collection=[])
    monkeypatch.setattr(cleanup,"observe",lambda *a:({FP:{}},data))
    monkeypatch.setattr(cleanup,"telemetry",lambda *a:{})
    monkeypatch.setattr(cleanup,"plan",lambda *a:[dict(fingerprint=FP,action="DELETE_FORCE_FALSE",reason="ELIGIBLE")])
    def submit(s,e,fp,before,fd,**kw):
        cleanup._write(fd,dict(schema=1,state="REVIEW_REQUIRED",fingerprint=fp))
        return "REVIEW_REQUIRED"
    attempt=Mock(side_effect=submit)
    monkeypatch.setattr(cleanup,"submit",attempt)
    assert cleanup.run(settings,env,apply=True)["state"]=="REVIEW_REQUIRED"
    assert cleanup.run(settings,env,apply=True)["state"]=="REVIEW_REQUIRED"
    attempt.assert_called_once()
    assert json.loads((old/"state.json").read_text())["state"]=="VERIFIED"


def test_scheduled_cleanup_reports_independently(monkeypatch):
    from vcf_cert_renewer import trust
    events=Mock()
    apply=Mock(return_value=dict(state="DELETED",fingerprint=FP,
                                 certificates=[dict(reason="ELIGIBLE")]))
    monkeypatch.setattr(cleanup,"run",apply)
    trust.scheduled(None,{},events)
    apply.assert_not_called()
    env={"TRUST_CLEANUP_ENABLED":"true"}
    trust.scheduled(None,env,events)
    apply.assert_called_once_with(None,env,apply=True)
    events.emit.assert_called_once_with("VCF-7108",outcome="DELETED",component="OPERATIONS",
                                        fingerprint=FP,reasons={"ELIGIBLE":1})


def observation(at, *, inventory=(), heartbeat=100, collected=10, alerts=()):
    return ({fp:{} for fp in inventory},
            dict(live={"OPERATIONS":"b"*64},configurations={"adapter":"cfg"},collection=[],
                 activity={"adapter":[heartbeat,collected]},interval_seconds=300,
                 active_alerts=list(alerts),observed_at=at.isoformat()))


def test_reconcile_acknowledged_delete_after_two_intervals(tmp_path):
    before=observation(NOW,inventory=[FP])
    record=dict(schema=1,state="REVIEW_REQUIRED",fingerprint=FP,decision="ACCEPTED",http_status=204,
                before=cleanup.stable(before),verification_baseline=cleanup.telemetry(before))
    with cleanup._locked_state(tmp_path,cleanup.name_for(FP)) as fd:
        cleanup._write(fd,record)
    start=NOW+timedelta(seconds=10)
    assert cleanup.reconcile_pending(tmp_path,observation(start))=="VERIFY_PENDING"
    assert cleanup.reconcile_pending(tmp_path,observation(start+timedelta(seconds=299),
                                                           heartbeat=101,collected=11))=="VERIFY_PENDING"
    assert cleanup.reconcile_pending(tmp_path,observation(start+timedelta(minutes=5),
                                                           heartbeat=101,collected=11))=="VERIFY_PENDING"
    assert cleanup.reconcile_pending(tmp_path,observation(start+timedelta(minutes=10),
                                                           heartbeat=102,collected=12))=="VERIFIED"
    assert cleanup.reconcile_pending(tmp_path,observation(start+timedelta(minutes=11))) is None


@pytest.mark.parametrize("reason", ["alarm","collection","unknown_response"])
def test_failed_verification_never_reopens_deletion(tmp_path,reason):
    before=observation(NOW,inventory=[FP])
    record=dict(schema=1,state="REVIEW_REQUIRED",fingerprint=FP,decision="ACCEPTED",http_status=204,
                before=cleanup.stable(before),verification_baseline=cleanup.telemetry(before))
    if reason=="unknown_response":
        record.update(decision="UNKNOWN",http_status=None)
    with cleanup._locked_state(tmp_path,cleanup.name_for(FP)) as fd:
        cleanup._write(fd,record)
    start=NOW+timedelta(seconds=1)
    if reason=="collection":
        assert cleanup.reconcile_pending(tmp_path,observation(start))=="VERIFY_PENDING"
    now=start+timedelta(minutes=5)
    assert cleanup.reconcile_pending(tmp_path,observation(now,alerts=["new"] if reason=="alarm" else []))=="REVIEW_REQUIRED"
    assert cleanup.reconcile_pending(tmp_path,observation(now+timedelta(minutes=5),
                                                           heartbeat=800,collected=100))=="REVIEW_REQUIRED"


def test_recheck_blocks_changed_reference_before_intent(tmp_path,monkeypatch):
    s=Settings.load(environ={"OUTPUT_DIR":str(tmp_path)})
    base=observation(NOW,inventory=[FP])
    monkeypatch.setattr(cleanup,"observe",lambda *a:base)
    monkeypatch.setattr(cleanup,"plan",lambda *a:[dict(fingerprint=FP,action="DELETE_FORCE_FALSE",reason="ELIGIBLE")])
    monkeypatch.setattr(cleanup,"diagnostic",lambda *a,**kw:{"classification":"CONSUMERS"})
    client=Mock()
    monkeypatch.setattr(cleanup,"VcfApiClient",lambda *a,**kw:client)
    monkeypatch.setattr(cleanup,"exchange_token",lambda *a:"test")
    with pytest.raises(ValueError,match="DEPENDENCY_EVIDENCE_CHANGED"):
        cleanup.run(s,{"TRUST_CLEANUP_ENABLED":"true","TRUST_CLEANUP_DIAGNOSTIC":"/fixture"},apply=True)
    client.session.delete.assert_not_called()
    assert not (tmp_path/cleanup.name_for(FP)/"state.json").exists()


def test_cleanup_scheduler_failure_is_advisory(monkeypatch):
    from vcf_cert_renewer import trust
    events=Mock()
    monkeypatch.setattr(cleanup,"run",Mock(side_effect=RuntimeError))
    assert trust.scheduled(None,{"TRUST_CLEANUP_ENABLED":"true"},events) is None
    assert events.emit.call_args.kwargs["outcome"]=="BLOCKED_OR_UNCERTAIN"
