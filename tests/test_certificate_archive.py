from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
import tarfile
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from vcf_cert_renewer import certificate_archive as archive, cleanup, signer
from vcf_cert_renewer.config import Settings
from test_fullchain import make_certificate


def issue(name="archived.example", *, ca=False):
    key = ec.generate_private_key(ec.SECP256R1())
    identity = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    return make_certificate(identity, identity, key.public_key(), key, ca=ca), key


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def test_persistent_archive_and_deduplication(tmp_path):
    cert, _ = issue()
    fp = archive.save(tmp_path, cert)
    path = tmp_path / ".certificate-archive" / (fp + ".pem")
    original_inode = path.stat().st_ino
    assert archive.save(tmp_path, cert) == fp
    assert archive.load(Path(str(tmp_path)), fp) == cert
    assert path.stat().st_ino == original_inode
    assert list(path.parent.iterdir()) == [path]


def test_fingerprint_mismatch_is_not_replaced(tmp_path):
    cert, _ = issue()
    wrong, _ = issue()
    fp = archive.save(tmp_path, cert)
    path = tmp_path / ".certificate-archive" / (fp + ".pem")
    path.write_bytes(pem(wrong))
    with pytest.raises(ValueError, match="MISMATCH"):
        archive.load(tmp_path, fp)
    with pytest.raises(ValueError, match="MISMATCH"):
        archive.save(tmp_path, cert)
    assert path.read_bytes() == pem(wrong)


def test_chain_and_private_key_exclusion(tmp_path):
    leaf, key = issue()
    root, _ = issue("root", ca=True)
    issuer, _ = issue("intermediate", ca=True)
    raw_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    mixed = tmp_path / "chain.pem"
    mixed.write_bytes(pem(leaf) + raw_key + pem(issuer) + pem(root))
    with pytest.raises(ValueError):
        archive.certificates(raw_key)
    archive.archive_files(tmp_path, (mixed,))
    entries = list((tmp_path / ".certificate-archive").glob("*.pem"))
    assert len(entries) == 3
    assert all(b"PRIVATE KEY" not in p.read_bytes() for p in entries)


def test_tar_members_are_streamed_without_extraction(tmp_path):
    cert, _ = issue()
    other, _ = issue()
    backup = tmp_path / "backup.tar"
    with tarfile.open(backup, "w") as tar:
        for name, value in [("out/leaf.crt", pem(cert)), ("../escape.pem", pem(other)),
                            ("/absolute.pem", pem(other)), ("out/leaf.key", pem(other)),
                            ("out/broken.crt", b"malformed")]:
            entry = tarfile.TarInfo(name)
            entry.size = len(value)
            tar.addfile(entry, BytesIO(value))
        link = tarfile.TarInfo("out/link.crt")
        link.type = tarfile.SYMTYPE
        link.linkname = "/absolute.pem"
        tar.addfile(link)
    found, rejected = archive.discover(tmp_path, backups=[backup])
    assert list(found) == [archive.fingerprint(cert)]
    assert rejected == 1
    assert list(tmp_path.iterdir()) == [backup]


def test_signing_preserves_overwritten_leaf(tmp_path, monkeypatch):
    prior, _ = issue()
    current, key = issue()
    issuer, _ = issue("issuer", ca=True)
    settings = Settings.load(environ={"OUTPUT_DIR": str(tmp_path)})
    directory = tmp_path / "acme" / settings.acme_mode / "certificates"
    directory.mkdir(parents=True)
    leaf = directory / "archived.example.crt"
    leaf.write_bytes(pem(prior))
    ca = directory / "archived.example.issuer.crt"
    ca.write_bytes(pem(issuer))
    csr = x509.CertificateSigningRequestBuilder().subject_name(current.subject).sign(key, hashes.SHA256())
    path = tmp_path / "archived.csr"
    path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setattr(signer, "csr_names", lambda p: ["archived.example"])
    monkeypatch.setattr(signer, "lego_command", lambda *a: (["fixture"], {}))
    monkeypatch.setattr(signer, "verify_lego_provider", Mock())
    monkeypatch.setattr(signer.subprocess, "run", lambda *a, **k: leaf.write_bytes(pem(current)))
    monkeypatch.setattr(signer, "_matching_leaf", lambda *a: leaf)
    assert signer.sign_csr(settings, path)["result"] == "SIGNED"
    for cert in (prior,current,issuer):
        assert archive.load(tmp_path,archive.fingerprint(cert))==cert


@pytest.mark.parametrize("ca", [False, True])
def test_archive_classifies_with_grace_and_protects_corruption(tmp_path, ca):
    cert, _ = issue(ca=ca)
    fp = archive.save(tmp_path, cert)
    settings = Settings.load(environ={"OUTPUT_DIR": str(tmp_path)})
    evidence = cleanup.metadata(cert)
    expiry = datetime.fromisoformat(evidence["not_after"])
    observation = ({fp: dict(evidence, dependencies=[], flags=[])}, {"live": {}})
    first = cleanup.plan(settings, {}, observation, as_of=expiry + timedelta(days=6))[0]
    assert first["reason"] == "GRACE_PERIOD" and first["ca"] is ca
    second = cleanup.plan(settings, {}, observation, as_of=expiry + timedelta(days=7))[0]
    assert second["reason"] == ("CA" if ca else "DEPENDENCY_UNKNOWN")
    path = tmp_path / ".certificate-archive" / (fp + ".pem")
    path.write_bytes(b"malformed")
    assert cleanup.plan(settings, {}, observation, as_of=expiry + timedelta(days=7))[0]["reason"] == "X509_UNAVAILABLE"
    path.unlink()
    assert cleanup.plan(settings, {}, observation, as_of=expiry + timedelta(days=7))[0]["reason"] == "X509_UNAVAILABLE"


def test_fullchain_archives_both_versions_and_all_members(tmp_path):
    from test_fullchain import FullchainTests
    from vcf_cert_renewer.fullchain import build_vcf_fullchain
    chains = [FullchainTests().chain(), FullchainTests().chain()]
    output = tmp_path / "chain.pem"
    for leaf, intermediate, root in chains:
        leaf_path = tmp_path / "leaf.crt"
        issuer_path = tmp_path / "issuers.crt"
        leaf_path.write_bytes(pem(leaf))
        issuer_path.write_bytes(pem(intermediate) + pem(root))
        build_vcf_fullchain(leaf_path, issuer_path, output, max_downloads=0)
    for chain in chains:
        for cert in chain:
            assert archive.load(tmp_path, archive.fingerprint(cert)) == cert
