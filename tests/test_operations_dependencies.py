from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vcf_cert_renewer import cleanup, operations_dependencies as provider
from vcf_cert_renewer.config import Settings

FP = "a"*64
ADAPTER = "6a8993b0-5769-4ad4-b812-1a15bd2e92a1"
HOST = "ops.example"


def number(value,size):
    return value.to_bytes(size,"big")


def utf(text):
    return number(len(text),2)+text.encode("ascii")


def string(text):
    return b"\x74"+utf(text)


def descriptor(name,fields=(),flags=2):
    entries = b"".join(kind.encode()+utf(field)+(string("Lfixture;") if kind=="L" else b"")
                       for kind,field in fields)
    return b"\x72"+utf(name)+bytes(8)+bytes([flags])+number(len(fields),2)+entries+b"\x78\x70"


def blob(refs):
    entries = b"".join(
        b"\x73"+descriptor(provider.REFERENCE,[("L","id"),("L","type")])+string(ident)+
        b"\x7e"+descriptor(provider.REFERENCE+"$CertificateTrustObjectType",flags=18)+string(kind)
        for kind,ident in refs)
    size=number(len(refs),4)
    collection=(b"\x73"+descriptor("java.util.ArrayList",[("I","size")],flags=3)+
                size+b"\x77\x04"+size+entries+b"\x78")
    fields=[("J","version")]+[("L",field) for field in ("certificateString","certificateTrustObjects",
            "enforceDateValidation","enforceHostnameVerification","known","thumbprint")]
    return bytes.fromhex("aced0005")+b"\x73"+descriptor(provider.ROOT,fields)+bytes(8)+string("test")+collection+bytes([0x70])*3+string(FP)


def snapshot(refs=(), association=False):
    return dict(schema=provider.SCHEMA,blob=blob(refs).hex(),locker=[],other_matches=0,
                adapters=[dict(id=ADAPTER,name="fixture",oversized=False,ids=json.dumps([FP] if association else []))],
                observed_at=datetime.now(timezone.utc).isoformat())


@pytest.mark.parametrize("refs,association,classification", [
    ([],False,"NONE"),([("CERTIFICATE_AUTHORITY",FP)],False,"SELF_REFERENCE"),
    ([("ADAPTER_INSTANCE",ADAPTER)],True,"CONSUMERS"),
    ([("LDAP","directory")],False,"CONSUMERS"),
    ([("CERTIFICATE_AUTHORITY",FP),("ADAPTER_INSTANCE",ADAPTER)],True,"CONSUMERS"),
    ([("ADAPTER_INSTANCE",ADAPTER)],False,"INCONSISTENT"),
    ([],True,"INCONSISTENT"),
])
def test_decodes_references_and_cross_checks_adapter(refs,association,classification):
    evidence=provider.inspect(snapshot(refs,association),FP,HOST)
    assert len(evidence["references"])==len(refs)
    assert evidence["adapter_count"]==association
    assert evidence["classification"]==classification
    assert cleanup.validate_dependency(evidence,FP,HOST)==evidence


def test_rejects_malformed_serialization_and_schema():
    broken=snapshot()
    broken["blob"]=broken["blob"][:-2]
    with pytest.raises(ValueError):
        provider.inspect(broken,FP,HOST)
    broken=snapshot()
    broken["schema"]={}
    with pytest.raises(ValueError,match="SCHEMA"):
        provider.inspect(broken,FP,HOST)


def test_pinned_appliance(tmp_path,monkeypatch):
    (tmp_path/"user/conf").mkdir(parents=True)
    (tmp_path/"common/lib").mkdir(parents=True)
    build=tmp_path/"user/conf/lastbuildversion.txt"
    build.write_text("VMware vCenter Operations Manager 9.1.2.0 Build 25946716")
    binary=tmp_path/"common/lib/persistence-1.0-SNAPSHOT.jar"
    binary.write_bytes(b"fixture")
    monkeypatch.setattr(provider,"PINS",{"persistence":provider.sha256(b"fixture").hexdigest()})
    provider.appliance(tmp_path)
    binary.write_bytes(b"other build")
    with pytest.raises(ValueError,match="BUILD"):
        provider.appliance(tmp_path)
    build.write_text("unsupported release")
    with pytest.raises(ValueError,match="VERSION"):
        provider.appliance(tmp_path)


def test_timeout_and_explicit_opt_in(monkeypatch):
    monkeypatch.setattr(provider,"appliance",Mock())
    timeout=Mock(side_effect=subprocess.TimeoutExpired("psql",12))
    monkeypatch.setattr(provider.subprocess,"run",timeout)
    with pytest.raises(SystemExit):
        provider.main([FP])
    timeout.assert_not_called()
    assert provider.main(["--allow-local-read",FP])==1
    assert "REPEATABLE READ READ ONLY" in timeout.call_args.kwargs["input"]


def test_stale_and_wrong_build():
    evidence=provider.inspect(snapshot(),FP,HOST)
    with pytest.raises(ValueError):
        cleanup.validate_dependency(dict(evidence,build=1),FP,HOST)
    stamp=(datetime.now(timezone.utc)-timedelta(minutes=1)).isoformat()
    with pytest.raises(ValueError,match="STALE"):
        cleanup.validate_dependency(dict(evidence,observed_at=stamp),FP,HOST)


@pytest.mark.parametrize("refs,association,reason",[
    ([],False,"ELIGIBLE"),([("CERTIFICATE_AUTHORITY",FP)],False,"SELF_REFERENCE"),
    ([("ADAPTER_INSTANCE",ADAPTER)],True,"ADAPTER_TRUST_ANCHOR"),
    ([],True,"DEPENDENCY_UNKNOWN"),
])
def test_plan_with_diagnostics(tmp_path,monkeypatch,refs,association,reason):
    s=Settings.load(environ={"OUTPUT_DIR":str(tmp_path),"VCF_URL":"https://"+HOST})
    expiry=(datetime.now(timezone.utc)-timedelta(days=8)).isoformat()
    row=dict(fingerprint=FP,subject="CN=leaf",not_after=expiry)
    cert=dict(row,basic_constraints={"ca":False},key_usage=[])
    monkeypatch.setattr(cleanup,"material",lambda *a:{FP:cert})
    evidence=provider.inspect(snapshot(refs,association),FP,HOST)
    diagnostic=Mock(return_value=evidence)
    monkeypatch.setattr(cleanup,"diagnostic",diagnostic)
    assert cleanup.plan(s,{},({FP:row},{"live":{}}))[0]["reason"]=="DEPENDENCY_UNKNOWN"
    diagnostic.assert_not_called()
    assert cleanup.plan(s,{"TRUST_CLEANUP_DIAGNOSTIC":"/fixture"},({FP:row},{"live":{}}))[0]["reason"]==reason


def test_controlled_authorization_denies_wrong_plan(tmp_path,monkeypatch):
    s=Settings.load(environ={"OUTPUT_DIR":str(tmp_path)})
    monkeypatch.setattr(cleanup,"observe",lambda *a:({},dict(live={},configurations={},collection=[])))
    monkeypatch.setattr(cleanup,"plan",lambda *a:[dict(fingerprint=FP,reason="SELF_REFERENCE")])
    monkeypatch.setattr(cleanup,"self_proof",lambda *a:{"classification":"SELF_REFERENCE"})
    submit=Mock()
    monkeypatch.setattr(cleanup,"submit",submit)
    args=SimpleNamespace(fingerprint=FP,apply=True,approved_plan="incorrect",reviewed_empty=FP)
    with pytest.raises(ValueError,match="APPROVAL"):
        cleanup.self_reference(args,s,{"TRUST_CLEANUP_SELF_REFERENCES_ENABLED":"true"})
    submit.assert_not_called()


def test_provider_failure_protects_verified_leaf(tmp_path,monkeypatch):
    s=Settings.load(environ={"OUTPUT_DIR":str(tmp_path),"VCF_URL":"https://"+HOST})
    expiry=(datetime.now(timezone.utc)-timedelta(days=8)).isoformat()
    row=dict(fingerprint=FP,subject="CN=leaf",not_after=expiry)
    cert=dict(row,basic_constraints={"ca":False},key_usage=[])
    monkeypatch.setattr(cleanup,"material",lambda *a:{FP:cert})
    monkeypatch.setattr(cleanup,"diagnostic",Mock(side_effect=subprocess.TimeoutExpired("diag",20)))
    result=cleanup.plan(s,{"TRUST_CLEANUP_DIAGNOSTIC":"/fixture"},({FP:row},{"live":{"VCENTER":"b"*64}}))
    assert result[0]["reason"]=="DEPENDENCY_UNKNOWN" and result[0]["action"]=="RETAIN"
    with pytest.raises(ValueError,match="INVALID_GRACE"):
        cleanup.plan(s,{"TRUST_CLEANUP_GRACE_DAYS":"6"},({FP:row},{"live":{}}))
