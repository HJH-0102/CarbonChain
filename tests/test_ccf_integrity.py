"""Detached-signature and file-integrity negative branches."""
import hashlib

from eth_account import Account

from signing_protocol import certificate_typed_data, recover_typed_data, sha256_digest, sign_typed_data


def certificate_payload(pdf_hash):
    digest = sha256_digest({"value": "42.000000", "unit": "kgCO2e"})
    return {
        "certificate_version_id": "CERT-1:r1", "passport_id": "BAT-1", "revision": 1,
        "supersedes": "", "issuer_organization_id": "ORG-REGULATOR",
        "signer_key_id": "regulator-certificate-2026-01", "claims_digest": digest,
        "pdf_sha256": pdf_hash, "methodology_digest": digest, "factor_set_digest": digest,
        "calculation_snapshot_digest": digest, "template_version_digest": digest,
        "issued_at": 1791648000, "valid_from": 1791648000, "valid_until": 1980806400,
        "operation_id": "certificate.issue:CERT-1:r1", "nonce": "nonce-cert-1",
        "deadline": 1791648600,
    }


def test_certificate_signature_and_pdf_tampering_are_independently_detected(tmp_path):
    pdf = tmp_path / "certificate.pdf"
    pdf.write_bytes(b"%PDF-1.4\nnew-carbonchain-certificate")
    expected_hash = hashlib.sha256(pdf.read_bytes()).hexdigest()
    account = Account.create()
    typed = certificate_typed_data(chain_id=20261012,
                                   contract_address="0x0000000000000000000000000000000000000123",
                                   payload=certificate_payload(expected_hash))
    signature = sign_typed_data(account.key, typed)
    assert recover_typed_data(typed, signature) == account.address
    pdf.write_bytes(pdf.read_bytes() + b"tampered")
    assert hashlib.sha256(pdf.read_bytes()).hexdigest() != expected_hash
    tampered = certificate_typed_data(chain_id=20261012,
                                      contract_address="0x0000000000000000000000000000000000000123",
                                      payload={**certificate_payload(expected_hash), "passport_id": "BAT-2"})
    assert recover_typed_data(tampered, signature) != account.address
