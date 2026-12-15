"""Validation and import of CA-signed certificate chains."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .certificates import resolve_fleet_certificate, is_automation_external_tls
from .client import VcfApiClient

_PEM_CERTIFICATE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+.+?-----END CERTIFICATE-----\s*", re.DOTALL)


@dataclass(frozen=True)
class CertificateChainInfo:
    common_name: str | None
    dns_names: tuple[str, ...]
    certificate_count: int


def parse_certificate_chain(
    pem_chain: bytes,
) -> tuple[list[x509.Certificate], CertificateChainInfo]:
    """Parse a leaf-first PEM chain and return safe display information."""
    blocks = _PEM_CERTIFICATE.findall(pem_chain)
    if not blocks:
        raise ValueError("certificate file did not contain a PEM certificate")
    certificates = [x509.load_pem_x509_certificate(block) for block in blocks]
    leaf = certificates[0]
    common_names = leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    common_name = common_names[0].value if common_names else None
    try:
        dns_names = tuple(leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        dns_names = ()
    return certificates, CertificateChainInfo(
        common_name, dns_names, len(certificates))


def validate_chain_for_csr(
    pem_chain: bytes, csr_pem: str, fqdn: str,
) -> CertificateChainInfo:
    """Ensure the signed leaf names and public key match the selected VCF CSR."""
    certificates, info = parse_certificate_chain(pem_chain)
    wanted = fqdn.rstrip(".").lower()
    names = {name.rstrip(".").lower() for name in info.dns_names}
    if info.common_name:
        names.add(info.common_name.rstrip(".").lower())
    if wanted not in names:
        raise ValueError(f"leaf certificate does not contain hostname {fqdn}")

    csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    encoding = serialization.Encoding.DER
    public_format = serialization.PublicFormat.SubjectPublicKeyInfo
    leaf_key = certificates[0].public_key().public_bytes(encoding, public_format)
    csr_key = csr.public_key().public_bytes(encoding, public_format)
    if leaf_key != csr_key:
        raise ValueError("leaf certificate public key does not match the VCF CSR")
    return info


def list_imported_certificates(client: VcfApiClient) -> list[dict[str, Any]]:
    """List entries from the documented VCF certificate-store endpoint."""
    payload = client._request("GET", "/suite-api/api/certificate").json()
    if not isinstance(payload, dict) or not isinstance(
        payload.get("certificates"), list
    ):
        raise ValueError(
            "VCF certificate-store response did not contain certificates")
    return payload["certificates"]


def import_certificate_chain(
    client: VcfApiClient, pem_chain: bytes, fqdn: str,
    *, filename: str = "certificate-chain.pem",
    expected_certificate: dict[str, Any] | None = None,
    validated_csr: str | None = None,
    on_mutation_attempt: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Discover, validate against the CSR, and import a complete PEM chain."""
    certificate = resolve_fleet_certificate(client.query_certificates(), fqdn,
                                            expected_certificate=expected_certificate)
    certificate_id = certificate.get("certificateResourceKey")
    common_name = certificate.get("issuedToCommonName") or fqdn
    if not isinstance(certificate_id, str) or not certificate_id:
        raise ValueError("discovered certificate has no certificateResourceKey")
    if not isinstance(common_name, str) or not common_name:
        raise ValueError("discovered certificate has no common name")
    if validated_csr is not None:
        # The renewal pipeline passes the exact CSR that passed strict identity
        # validation and was signed; do not make a weaker second selection.
        csr_pem = validated_csr
    elif is_automation_external_tls(certificate):
        csr_pem = client.fetch_csr(
            certificate_id, common_name, expected_fqdn=fqdn, strict_dns_san=True,
            appliance=str(certificate.get("appliance") or ""),
            component=str(certificate.get("vcfComponent") or "") or None)
    else:
        csr_pem = client.fetch_csr(certificate_id, common_name)
    info = validate_chain_for_csr(pem_chain, csr_pem, fqdn)
    if is_automation_external_tls(certificate) and fqdn.rstrip(".").lower() not in {
            name.rstrip(".").lower() for name in info.dns_names}:
        raise ValueError("VCF Automation signed certificate lacks the endpoint DNS SAN")
    if validated_csr and info.certificate_count > 1 and client.verify_tls is True:
        # Fleet resolution requires the leaf. Do not send a partial chain on a cache miss.
        plan = import_plan(pem_chain, list_imported_certificates(client))
        if plan["action"] == "REUSE":
            return {"result": "REUSED", "importedCertificateId": plan["leaf"],
                    "commonName": info.common_name, "dnsNames": list(info.dns_names),
                    "certificateCount": info.certificate_count, "workflowStatus": "NOT_APPLICABLE"}
    if on_mutation_attempt:
        on_mutation_attempt()
    response = client._request(
        "POST", "/suite-api/api/certificate",
        headers={"Content-Type": None},
        files={"certificateFile": (
            filename, pem_chain, "application/x-pem-file")},
    )
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("VCF import response was not a JSON object")
    if client._state(payload) in {"FAILED", "ERROR", "CANCELLED", "CANCELED", "ABORTED"}:
        raise ValueError("Fleet certificate import failed")
    imported = payload.get("certificates")
    if imported is not None and not isinstance(imported, list):
        raise ValueError("VCF import response contained invalid certificates data")
    first = imported[0] if imported and isinstance(imported[0], dict) else {}
    if is_automation_external_tls(certificate) and not (first.get("id") or first.get("thumbprint")):
        raise ValueError("Fleet certificate import did not confirm an imported certificate")
    return {"result": "IMPORTED",
            "importedCertificateId": first.get("id") or first.get("thumbprint"),
            "commonName": info.common_name, "dnsNames": list(info.dns_names),
            "certificateCount": info.certificate_count,
            "workflowStatus": payload.get("state") or payload.get("status")
            or "NOT_APPLICABLE"}


def import_plan(chain, inventory, *, leaf_required=True):
    """Compare a validated full chain with a store. Membership alone is not trust."""
    from datetime import datetime, timezone
    from cryptography.hazmat.primitives import hashes
    from .fullchain import _self_signed, _verify_child
    certificates, _ = parse_certificate_chain(chain)
    if len(certificates) < 2 or not _self_signed(certificates[-1]) or _PEM_CERTIFICATE.sub(b"", chain).strip():
        raise ValueError("INCOMPLETE_CHAIN")
    fingerprints = []
    now = datetime.now(timezone.utc)
    for index, cert in enumerate(certificates):
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        start = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
        end = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        if constraints.ca != (index > 0) or not start <= now < end:
            raise ValueError("INVALID_CERTIFICATE_ROLE_OR_TIME")
        try:
            usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            usage = None
        if usage and usage.key_cert_sign != constraints.ca:
            raise ValueError("INVALID_KEY_USAGE")
        if index:
            if constraints.path_length is not None and index - 1 > constraints.path_length:
                raise ValueError("INVALID_PATH_LENGTH")
            _verify_child(certificates[index-1], cert)
        fingerprints.append(cert.fingerprint(hashes.SHA256()).hex())
    known = set()
    for entry in inventory:
        value = entry["thumbprint"].lower()
        if not re.fullmatch("[a-f0-9]{64}", value) or value in known:
            raise ValueError("AMBIGUOUS_INVENTORY")
        known.add(value)
    missing = list(dict.fromkeys(fp for fp in fingerprints[int(not leaf_required):] if fp not in known))
    return dict(leaf=fingerprints[0], missing=missing,
                action="REUSE" if not missing else "FULL_CHAIN" if leaf_required else "CA_ONLY_REVIEW")
