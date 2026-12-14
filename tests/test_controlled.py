from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vcf_cert_renewer import controlled, trust
from vcf_cert_renewer.config import Settings


@pytest.mark.parametrize("timeout", [True, False])
def test_review_and_single_submission(tmp_path, monkeypatch, timeout):
    fp = "a" * 64
    args = SimpleNamespace(fingerprint=fp, recovery_pem=tmp_path / "leaf.pem",
                           approved_plan="plan", reviewed_empty=fp, grace_exception=None, apply=False)
    args.recovery_pem.write_bytes(b"fixture")
    settings = Settings.load(overrides={"OUTPUT_DIR": str(tmp_path), "VCF_BASE_URL": "https://ops.example"})
    client = Mock()
    monkeypatch.setattr(controlled, "VcfApiClient", lambda *a, **kw: client)
    monkeypatch.setattr(controlled, "exchange_token", lambda s: "fixture")
    deadline = datetime.now(timezone.utc) + timedelta(days=1)
    monkeypatch.setattr(controlled, "snapshot", lambda *a: ("plan", [fp, "b"*64], deadline))
    monkeypatch.setattr(controlled, "audit", lambda *a: dict(errors={}, certificates=[dict(fingerprint="b"*64)]))
    assert controlled.execute(args, settings, {})["state"] == "REVIEW_REQUIRED"
    args.apply = True
    with pytest.raises(ValueError, match="GRACE_PERIOD"):
        controlled.execute(args, settings, {})
    args.grace_exception = fp
    args.approved_plan = "stale"
    with pytest.raises(ValueError, match="REVIEW_REQUIRED"):
        controlled.execute(args, settings, {})
    client.session.delete.assert_not_called()
    args.approved_plan = "plan"
    if timeout:
        client.session.delete.side_effect = TimeoutError
    else:
        client.session.delete.return_value.status_code = 204
    for _ in range(2):
        assert controlled.execute(args, settings, {})["state"] == "REMOVED_HEALTH_PENDING"
    client.session.delete.assert_called_once()
    assert client.session.delete.call_args.kwargs["params"] == {"thumbprint": fp, "force": "false"}


@pytest.mark.parametrize("comparison,connection,action", [
    ("MATCH", "UP", "NO_CHANGE"),
    ("MATCH", "DOWN", "CHECK_REGISTRATION_AND_IDENTITY"),
    ("UNKNOWN", "UP", "CHECK_REGISTRATION_AND_IDENTITY"),
    ("MISMATCH", "DOWN", "REVIEW_IN_PLACE_RESOLVE"),
])
def test_in_place_decision(comparison, connection, action):
    assert trust.manager_action(dict(comparison=comparison, connection=connection,
                                     registration="REGISTERED")) == action
