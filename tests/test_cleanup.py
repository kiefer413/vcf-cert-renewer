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


def test_cleanup_scheduler_failure_is_advisory(monkeypatch):
    from vcf_cert_renewer import trust
    events=Mock()
    monkeypatch.setattr(cleanup,"run",Mock(side_effect=RuntimeError))
    assert trust.scheduled(None,{"TRUST_CLEANUP_ENABLED":"true"},events) is None
    assert events.emit.call_args.kwargs["outcome"]=="BLOCKED_OR_UNCERTAIN"


def plan_fixture(monkeypatch, tmp_path):
    s = Settings.load(environ={"OUTPUT_DIR": str(tmp_path)})
    expiry = (datetime.now(timezone.utc)-timedelta(days=8)).isoformat()
    row = dict(fingerprint=FP, not_after=expiry, subject="CN=old", dependencies=[], flags=[], trusted_objects=None)
    cert = dict(row, basic_constraints={"ca":False}, key_usage=["digital_signature"])
    monkeypatch.setattr(cleanup, "material", lambda *a: {FP: cert})
    data = dict(live={},configurations={},collection=[])
    return s, row, cert, ({FP:row},data)


def test_standard_plan_uses_server_check_without_diagnostic(monkeypatch,tmp_path):
    s,row,cert,obs = plan_fixture(monkeypatch,tmp_path)
    result=cleanup.plan(s,{},obs)[0]
    assert result["action"]=="DELETE_FORCE_FALSE"
    assert result["dependency_check"]=="SERVER_FORCE_FALSE"
    # Removed legacy launcher settings cannot execute any external command.
    assert cleanup.plan(s,{"TRUST_CLEANUP_DIAGNOSTIC":"/unsupported"},obs)==[result]


@pytest.mark.parametrize("change,reason",[("archive","X509_UNAVAILABLE"),("ca","CA"),
    ("consumer","KNOWN_CONSUMER"),("active","PROTECTED"),("grace","GRACE_PERIOD")])
def test_plan_keeps_identity_and_consumer_protection(monkeypatch,tmp_path,change,reason):
    s,row,cert,obs=plan_fixture(monkeypatch,tmp_path)
    if change=="archive":monkeypatch.setattr(cleanup,"material",lambda *a:{})
    if change=="ca":cert["basic_constraints"]["ca"]=True
    if change=="consumer":row["dependencies"]=["adapter"]
    if change=="active":obs[1]["live"]["SDDC_MANAGER"]=FP
    env={"TRUST_CLEANUP_GRACE_DAYS":"9"} if change=="grace" else {}
    result=cleanup.plan(s,env,obs)[0]
    assert result["reason"]==reason and result["action"]=="RETAIN"


def test_recheck_changed_eligibility_prevents_delete(monkeypatch,tmp_path):
    s,row,cert,obs=plan_fixture(monkeypatch,tmp_path)
    monkeypatch.setattr(cleanup,"observe",lambda *a:obs)
    good=dict(fingerprint=FP,action="DELETE_FORCE_FALSE",reason="ELIGIBLE")
    plans=iter([[good],[dict(good,action="RETAIN",reason="KNOWN_CONSUMER")]])
    monkeypatch.setattr(cleanup,"plan",lambda *a:next(plans))
    monkeypatch.setattr(cleanup,"exchange_token",lambda *a:"synthetic")
    monkeypatch.setattr(cleanup,"telemetry",lambda *a:{})
    client=Mock()
    monkeypatch.setattr(cleanup,"VcfApiClient",lambda *a,**kw:client)
    with pytest.raises(ValueError,match="PREDELETE_ELIGIBILITY_CHANGED"):
        cleanup.run(s,{"TRUST_CLEANUP_ENABLED":"true"},apply=True)
    client.session.delete.assert_not_called()
    assert not (tmp_path/cleanup.name_for(FP)/"state.json").exists()


@pytest.mark.parametrize("value",["true","false"])
def test_documented_validation_setting(monkeypatch,value):
    reads=[]
    def get(client,path):
        reads.append(path)
        return dict(key=cleanup.VALIDATION_KEY,values=[value])
    monkeypatch.setattr(cleanup,"get",get)
    result=cleanup.standard_validation(Mock())
    assert reads==["/suite-api/api/deployment/config/globalsettings/"+cleanup.VALIDATION_KEY]
    assert result["enabled"] is (value=="true")
    if value=="false":assert "REGISTRATION" in result["impact"]


def test_unknown_validation_setting_protects(monkeypatch):
    monkeypatch.setattr(cleanup,"get",lambda *a:dict(key=cleanup.VALIDATION_KEY,values=[]))
    with pytest.raises(ValueError,match="VALIDATION_SETTING_UNAVAILABLE"):
        cleanup.standard_validation(Mock())


def referenced_fixture(monkeypatch,tmp_path):
    from vcf_cert_renewer import monitoring
    s,row,cert,obs=plan_fixture(monkeypatch,tmp_path)
    host="sddc.example.com"
    replacement="b"*64
    now=datetime.now(timezone.utc)
    current=dict(fingerprint=replacement,subject="CN="+host,not_before=(now-timedelta(days=1)).isoformat(),
                 not_after=(now+timedelta(days=30)).isoformat(),dns_sans=[host],basic_constraints={"ca":False})
    obs[0][replacement]=dict(current)
    obs[1]["live"]={"SDDC_MANAGER":replacement}
    obs[1]["validation_setting"]={"enabled":True}
    args=SimpleNamespace(fingerprint=FP,replacement_fingerprint=replacement,replacement_endpoint=host,
                         confirmed_replacement_trust=True,trusted_object=["VCF01"],grace_exception=None,
                         approved_plan=None,yes=False,apply=False)
    monkeypatch.setattr(monitoring,"policy",lambda e:({"SDDC_MANAGER":host},None))
    monkeypatch.setattr(cleanup,"material",lambda *a:{FP:cert,replacement:current})
    monkeypatch.setattr(cleanup,"observe",lambda *a:obs)
    return s,args,obs


@pytest.mark.parametrize("field,value,error",[
    ("confirmed_replacement_trust",False,"CONFIRMATION"),
    ("trusted_object",[],"CONFIRMATION"),
    ("replacement_endpoint","elsewhere.example.com","ENDPOINT"),
    ("replacement_fingerprint","c"*64,"ENDPOINT"),
])
def test_inventory_alone_never_confirms_replacement(monkeypatch,tmp_path,field,value,error):
    s,args,obs=referenced_fixture(monkeypatch,tmp_path)
    setattr(args,field,value)
    with pytest.raises(ValueError,match=error):cleanup.referenced(args,s,{})


def test_referenced_plan_binds_objects_and_live_identity(monkeypatch,tmp_path):
    s,args,obs=referenced_fixture(monkeypatch,tmp_path)
    result=cleanup.referenced(args,s,{})
    assert result["approval"]["replacement_trust_confirmed"] is True
    args.trusted_object=["different adapter"]
    assert cleanup.referenced(args,s,{})["plan"]!=result["plan"]
    args.apply=True;args.yes=True;args.approved_plan=result["plan"]
    with pytest.raises(ValueError,match="INDIVIDUAL_APPROVAL_REQUIRED"):
        cleanup.referenced(args,s,{})


def test_referenced_submit_once_and_persist_approval(monkeypatch,tmp_path):
    s,args,obs=referenced_fixture(monkeypatch,tmp_path)
    monkeypatch.setattr(cleanup,"telemetry",lambda *a:{})
    args.approved_plan=cleanup.referenced(args,s,{})["plan"]
    args.apply=True;args.yes=True
    def submit(s,e,fp,before,fd,**kw):
        assert kw["force"] is True
        assert kw["approval"]["trusted_objects"]==["VCF01"]
        kw["recheck"]()
        cleanup._write(fd,dict(schema=1,state="REVIEW_REQUIRED",fingerprint=fp,approval=kw["approval"]))
        return "REVIEW_REQUIRED"
    call=Mock(side_effect=submit)
    monkeypatch.setattr(cleanup,"submit",call)
    assert cleanup.referenced(args,s,{})["state"]=="REVIEW_REQUIRED"
    with pytest.raises(ValueError):cleanup.referenced(args,s,{})
    call.assert_called_once()


def test_referenced_grace_requires_explicit_exception(monkeypatch,tmp_path):
    s,args,obs=referenced_fixture(monkeypatch,tmp_path)
    env={"TRUST_CLEANUP_GRACE_DAYS":"10"}
    with pytest.raises(ValueError,match="GRACE_EXCEPTION_REQUIRED"):
        cleanup.referenced(args,s,env)
    args.grace_exception=FP
    assert cleanup.referenced(args,s,env)["approval"]["grace_exception"]==FP


def test_no_force_submission_without_individual_proof(monkeypatch,tmp_path):
    s=Settings.load(environ={"OUTPUT_DIR":str(tmp_path)})
    monkeypatch.setattr(cleanup,"exchange_token",lambda *a:"synthetic")
    client=Mock();monkeypatch.setattr(cleanup,"VcfApiClient",lambda *a,**kw:client)
    with cleanup._locked_state(tmp_path,cleanup.name_for(FP)) as fd:
        with pytest.raises(ValueError,match="INDIVIDUAL_APPROVAL_REQUIRED"):
            cleanup.submit(s,{},FP,{},fd,force=True)
    client.session.delete.assert_not_called()


def test_standard_server_refusal_never_escalates_or_retries(monkeypatch,tmp_path):
    s,row,cert,obs=plan_fixture(monkeypatch,tmp_path)
    obs[1].update(activity={},interval_seconds=300,active_alerts=[],
                  observed_at=datetime.now(timezone.utc).isoformat())
    monkeypatch.setattr(cleanup,"observe",lambda *a:obs)
    monkeypatch.setattr(cleanup,"exchange_token",lambda *a:"synthetic")
    client=Mock()
    client.session.delete.return_value=SimpleNamespace(status_code=403,
        text="There are objects that trust this certificate")
    monkeypatch.setattr(cleanup,"VcfApiClient",lambda *a,**kw:client)
    env={"TRUST_CLEANUP_ENABLED":"true","TRUST_CLEANUP_SELF_REFERENCES_ENABLED":"true"}
    assert cleanup.run(s,env,apply=True)["state"]=="REFERENCED"
    assert cleanup.run(s,env,apply=True)["state"]=="NO_ELIGIBLE_CERTIFICATE"
    client.session.delete.assert_called_once()
    assert client.session.delete.call_args.kwargs["params"]["force"]=="false"


def test_referenced_recheck_blocks_changed_endpoint(monkeypatch,tmp_path):
    s,args,obs=referenced_fixture(monkeypatch,tmp_path)
    monkeypatch.setattr(cleanup,"telemetry",lambda *a:{})
    args.approved_plan=cleanup.referenced(args,s,{})["plan"]
    args.apply=True;args.yes=True
    def submit(s,e,fp,before,fd,**kw):
        obs[1]["live"]["SDDC_MANAGER"]="c"*64
        kw["recheck"]()
        pytest.fail("recheck should stop the request")
    monkeypatch.setattr(cleanup,"submit",submit)
    with pytest.raises(ValueError,match="REPLACEMENT_ENDPOINT_MISMATCH"):
        cleanup.referenced(args,s,{})


def test_referenced_rejects_protected_active_and_ca_leaves(monkeypatch,tmp_path):
    s,args,obs=referenced_fixture(monkeypatch,tmp_path)
    with pytest.raises(ValueError,match="REFERENCED_CERTIFICATE_PROTECTED"):
        cleanup.referenced(args,s,{"TRUST_PROTECTED_SHA256":FP})
    obs[1]["live"]["VCENTER"]=FP
    with pytest.raises(ValueError,match="REFERENCED_CERTIFICATE_PROTECTED"):
        cleanup.referenced(args,s,{})


def test_removed_experimental_and_internal_commands_are_unavailable():
    from vcf_cert_renewer.cli import _parser
    parser=_parser()
    for argv in (["trust","cleanup","--self-reference","--dry-run"],
                 ["trust","sync","--compute-manager","--dry-run"],
                 ["renew-scoped","--target","ops.example.com","--accept-unverified-rollback",
                  "--experimental-without-leaf-import"]):
        with pytest.raises(SystemExit):parser.parse_args(argv)
