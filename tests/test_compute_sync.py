from unittest.mock import Mock
from dataclasses import replace
import pytest
import requests

from vcf_cert_renewer import compute_sync as cm
from vcf_cert_renewer.config import Settings


def manager():
    return dict(id="11111111-2222-3333-4444-555555555555", resource_type="ComputeManager",
                server="VC.example", origin_type="vCenter", _revision=2, _protection="NOT_PROTECTED",
                create_service_account=True, display_name="original", description="retain",
                multi_nsx=False, tags=[dict(scope="project", tag="x")], reverse_proxy_https_port=443,
                set_as_oidc_provider=True, access_level_for_oidc="READ_ONLY", vpc_access_level="NONE",
                credential=dict(credential_type=cm.KIND), origin_properties=[],
                certificate=dict(type="CA_CERTIFICATE", issued_by="ca", issued_to="ca", not_after=123))


@pytest.mark.parametrize("key,value", [
    ("credential", {"credential_type": "SessionLoginCredential"}),
    ("extension_certificate", {}), ("unknown", False), ("_system_owned", True),
    ("server", "other.example"), ("create_service_account", False)])
def test_unsupported(key, value):
    with pytest.raises(ValueError):
        cm.writable({**manager(), key: value}, "vc.example")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    s = Settings.load(environ={"OUTPUT_DIR": str(tmp_path), "NSX_COMPUTE_MANAGER_SYNC_ENABLED": "true",
                               "NSX_COMPUTE_MANAGER_VCENTER_USERNAME": "testuser",
                               "NSX_COMPUTE_MANAGER_VCENTER_PASSWORD": "fake-secret"})
    client = Mock()
    client._request.return_value.status_code = 200
    before = dict(manager=manager()["id"], configuration="original", endpoint="https://nsx.example",
                  live="ab"*32, registered="cd"*32, connection="DOWN", registration="REGISTERED", revision=2)
    monkeypatch.setattr(cm, "observe", lambda *a: (cm.writable(manager(), "vc.example"), before.copy()))
    return s, client, before


def test_reconcile(setup):
    s, client, before = setup
    plan = cm.run(client, s, {})["plan"]
    with pytest.raises(ValueError):
        cm.run(client, replace(s, cm_enabled=False), {}, plan)
    for invalid in ("stale", ""):
        with pytest.raises(ValueError):
            cm.run(client, s, {}, invalid)
    assert cm.run(client, s, {}, plan)["state"] == "PENDING"
    args, kwargs = client._request.call_args
    assert args == ("PUT", cm.PATH + "/" + before["manager"]) and not kwargs["allow_redirects"]
    body = kwargs["json"].copy()
    cred = body.pop("credential")
    assert cred == dict(credential_type=cm.KIND, username="testuser", password="fake-secret",
                        thumbprint=":".join(["AB"]*32))
    assert body == {k:v for k,v in manager().items() if k not in {"credential","_protection","origin_properties"}}
    assert "fake-secret" not in (s.output_dir / ".compute-sync/state.json").read_text()
    before.update(registered=before["live"], revision=3)
    assert cm.run(client, s, {}, plan)["state"] == "PENDING"
    before.update(connection="UP", configuration="changed")
    assert cm.run(client, s, {}, plan)["state"] == "PENDING"
    before.update(configuration="original")
    assert cm.run(client, s, {}, plan)["state"] == "VERIFIED"
    assert cm.run(client, s, {}, plan)["state"] == "NO_CHANGE"
    client._request.assert_called_once()


@pytest.mark.parametrize("code,state", [(None,"PENDING"),(412,"REJECTED"),(503,"PENDING")])
def test_failure(setup, code, state):
    s, client, before = setup
    plan = cm.digest(before)
    client._request.side_effect = requests.HTTPError(response=Mock(status_code=code))
    for _ in range(2):
        assert cm.run(client, s, {}, plan)["state"] == state
    client._request.assert_called_once()


def test_inline_success(setup):
    s, client, before = setup
    def update(*a, **kw):
        before.update(registered=before["live"], revision=3, connection="UP")
        return Mock(status_code=200)
    client._request.side_effect = update
    assert cm.run(client, s, {}, cm.digest(before))["state"] == "VERIFIED"


def test_already_current(setup):
    s, client, before = setup
    before.update(registered=before["live"], connection="UP")
    assert cm.run(client, s, {}, cm.digest(before))["state"] == "NO_CHANGE"
    client._request.assert_not_called()


def test_scheduler_uses_provider_and_revision_lock(setup, monkeypatch):
    settings, client, before = setup
    monkeypatch.setattr(cm, "NsxApiClient", lambda *a, **k: client)
    assert cm.scheduled_sync(settings, {}) == "PENDING"
    assert cm.scheduled_sync(settings, {}) == "PENDING"
    client._request.assert_called_once()
    before.update(registered=before["live"], revision=3, connection="UP")
    assert cm.scheduled_sync(settings, {}) == "VERIFIED"
