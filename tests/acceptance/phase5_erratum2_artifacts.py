"""Create a corrected public conformance vector without rewriting history."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "backend")]

from backend.evidence.verification_bundle import ACCEPTED_SCHEMAS, _digest
from backend.evidence.manifest import manifest_digest
from backend.signing.evidence_typed_data import (
    EvidenceDomain, assertion_from_manifest, sign_evidence_assertion, typed_data_digest,
)
from phase4.attestation_set import attestation_set_digest, package_id_hash
from backend.evidence.merkle import generate_inclusion_proof


def main():
    vector = json.loads((ROOT / "tests/vectors/phase5_verifier_v1.json").read_text())
    vector["historicalVector"] = "tests/vectors/phase5_verifier_v1.json"
    vector["frozenEvidenceVector"] = "Phase5 Erratum #2 derived conformance sample; Phase1 vector unchanged"
    profile = vector["trustProfile"]
    profile["acceptedSchemas"] = [dict(schemaId=i, schemaVersion=v, digest=d) for i, v, d in ACCEPTED_SCHEMAS]
    profile.pop("trustProfileDigest")
    profile["trustProfileDigest"] = _digest("CarbonChain:VerifierTrustProfile:v1", profile)
    manifest = vector["conformanceManifest"]
    manifest["schema"]["version"] = "2"
    attestation = vector["attestation"]
    domain = EvidenceDomain(profile["eip712Domain"]["chainId"], profile["eip712Domain"]["verifyingContract"])
    message = assertion_from_manifest(
        manifest=manifest, manifest_digest=manifest_digest(manifest),
        organization_code=attestation["organizationCode"], key_id=attestation["keyId"],
        purpose=attestation["purpose"], signed_at=attestation["signedAt"],
        deadline=attestation["deadline"], nonce=attestation["nonce"],
    )
    # Existing publicly known conformance identity, never a deployment signer.
    attestation["signature"] = sign_evidence_assertion(bytes([17]) * 32, domain, message)
    attestation["assertionDigest"] = "0x" + typed_data_digest(domain, message).hex()
    from backend.signing.evidence_typed_data import assertion_to_json
    a = {**attestation, "assertion": assertion_to_json(message)}
    set_digest = "0x" + attestation_set_digest(
        package_id_hash(manifest["package_id"]), bytes.fromhex(manifest_digest(manifest)[7:]),
        1, [(typed_data_digest(domain, message), bytes.fromhex(attestation["signature"][2:]))],
    ).hex()
    common = dict(protocol="CarbonChain:VerificationBundle:v1", bundleVersion="1",
                  trustProfileDigest=profile["trustProfileDigest"], packageId=manifest["package_id"],
                  packageIdHash="0x" + package_id_hash(manifest["package_id"]).hex(),
                  evidenceVersion=1, manifest=manifest, manifestDigest=manifest_digest(manifest),
                  attestations=[a], attestationCount=1, attestationSetDigest=set_digest)
    leaves = vector["conformanceLeaves"]
    ordered = sorted(leaves, key=lambda row: row["path"].encode())
    full = dict(common, bundleMode="FULL", evidenceItems=leaves)
    selective = dict(common, bundleMode="SELECTIVE", disclosures=[dict(
        path=ordered[0]["path"], item=ordered[0]["item"], salt=ordered[0]["salt"],
        leafIndex=0, treeSize=len(leaves), auditPath=generate_inclusion_proof(ordered, 0))])
    vector["expected"].update(manifestDigest=manifest_digest(manifest), attestationSetDigest=set_digest,
                              fullContentDigest=_digest(common["protocol"], full),
                              selectiveContentDigest=_digest(common["protocol"], selective))
    path = ROOT / "tests/vectors/phase5_verifier_v1_erratum2.json"
    path.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"correctedConformanceProfileDigest": profile["trustProfileDigest"]}))


if __name__ == "__main__":
    main()
