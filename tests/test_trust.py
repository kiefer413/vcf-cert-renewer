from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from vcf_cert_renewer import trust
from vcf_cert_renewer.cli import _parser

NOW = datetime(2026, 1, 15, tzinfo=timezone.utc)
FP = "a" * 64


def entry(**values):
    row = trust.operations_entry(dict(thumbprint=FP, issuedTo="CN=test.example",
                                     issuedBy="CN=Issuer", expires="Thu Jan 08 01:00:00 CET 2026"))
    row.update(values)
    return row


@pytest.mark.parametrize("days, grace", [(6, True), (7, False), (8, False)])
@pytest.mark.parametrize("objects", [None, [], ["first", "second"]])
def test_expired_unknown_or_referenced(days, grace, objects):
    row = entry(trusted_objects=objects, not_after=(NOW - timedelta(days=days)).isoformat())
    trust.classify([row], {}, NOW, 7, set())
    assert row["expired"] and not row["eligible"]
    assert ("GRACE_PERIOD" in row["flags"]) == grace
    assert ("REFERENCED" if objects else "DEPENDENCIES_UNKNOWN") in row["flags"]


def test_same_subject_is_not_replacement_proof():
    rows = [entry(), entry(), entry(source="endpoints", fingerprint="b"*64)]
    trust.classify(rows, {"VCENTER": "b"*64}, NOW, 7, {FP})
    assert {"DUPLICATE", "SUSPECTED_STALE", "LIVE_LEAF_ABSENT", "ADMIN_PROTECTED"} <= set(rows[0]["flags"])
    assert "ACTIVE" in rows[-1]["flags"]
    assert all(r["action"] == "RETAIN" for r in rows)


def certificate(ca, root):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test.example")])
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Issuer")])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name if root else issuer)
            .serial_number(42).not_valid_before(NOW).not_valid_after(NOW + timedelta(days=30))
            .public_key(key.public_key()).add_extension(x509.BasicConstraints(ca, None), True)
            .sign(key, hashes.SHA256()))


@pytest.mark.parametrize("ca,root", [(True, True), (True, False), (False, False)])
def test_x509_over_api_category(ca, root):
    row = entry(**trust.metadata(certificate(ca, root)), certificate_type="CERTIFICATE_AUTHORITY")
    trust.classify([row], {}, NOW, 7, set())
    assert ("CA" in row["flags"]) == ca
    assert row["protected"] and not row["expired"]


@pytest.mark.parametrize("comparison", ["MATCH", "MISMATCH", "UNKNOWN"])
def test_manager_machine_certificate(monkeypatch, comparison):
    cert = certificate(False, False)
    item = dict(id="leaf", pem_encoded=cert.public_bytes(serialization.Encoding.PEM).decode())
    manager = dict(id=str(uuid4()), server="test.example")
    state = dict(machine_ssl_cert_id="missing" if comparison == "UNKNOWN" else "leaf")
    responses = iter([dict(results=[manager]), dict(results=[item]), state])
    monkeypatch.setattr(trust, "get", lambda *args: next(responses))
    live = trust._fingerprint(cert) if comparison == "MATCH" else FP
    _, checks = trust.nsx_entries(None, {"VCENTER": "test.example"}, {"VCENTER": live})
    assert checks[0]["comparison"] == comparison


@pytest.mark.parametrize("operation", ["cleanup", "sync"])
@pytest.mark.parametrize("mode", ["--apply", "--dry-run"])
def test_no_mutating_paths(operation, mode, monkeypatch, capsys):
    if operation == "cleanup":
        from vcf_cert_renewer import cleanup
        monkeypatch.setattr(cleanup,"observe",lambda *a: ({},{ }))
    args = _parser().parse_args(["trust", operation, mode, "--json"])
    monkeypatch.setattr(trust, "audit", lambda *args: dict(errors={}, compute_managers=[], proposed_deletions=[]))
    assert trust.cli(args, None, {}) == int(mode == "--apply")
    assert ("APPLY_BLOCKED" in capsys.readouterr().out) == (mode == "--apply" and operation == "sync")


def test_no_default_external_calls_and_advisory_failure(tmp_path, monkeypatch):
    settings = SimpleNamespace(output_dir=tmp_path)
    audit = Mock(side_effect=RuntimeError("secret"))
    monkeypatch.setattr(trust, "audit", audit)
    events = Mock()
    trust.scheduled(settings, {}, events)
    audit.assert_not_called()
    trust.scheduled(settings, {"TRUST_SYNC_ENABLED": "true"}, events)
    assert "secret" not in str(events.mock_calls)
    events.emit.assert_called_once()


def test_persistent_deduplication(tmp_path, monkeypatch):
    settings = SimpleNamespace(output_dir=tmp_path)
    events = Mock()
    data = dict(certificates=[dict(flags=["EXPIRED"], expired=True)], errors={}, compute_managers=[])
    monkeypatch.setattr(trust, "audit", lambda *args: data)
    env = {"TRUST_AUDIT_ENABLED": "true"}
    trust.scheduled(settings, env, events)
    count = events.emit.call_count
    trust.scheduled(settings, env, events)
    assert count and events.emit.call_count == count
    assert trust.summary(tmp_path)["counts"]["EXPIRED"] == 1
