"""Database guards reproduced in Release Baseline V1.

The frozen Phase 2/3 migration files remain the audit artifacts.  This module
contains the same current-domain guards for the one-step empty-database
bootstrap and is intentionally PostgreSQL-specific.
"""


def install_phase_guards(op) -> None:
    op.execute("""
    CREATE OR REPLACE FUNCTION cc_release_schema_mutation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NOT ((OLD.status = NEW.status) OR (OLD.status = 'DRAFT' AND NEW.status = 'ACTIVE') OR (OLD.status = 'ACTIVE' AND NEW.status = 'RETIRED')) THEN
        RAISE EXCEPTION 'invalid evidence schema/profile state transition';
      END IF;
      IF OLD.status IN ('ACTIVE','RETIRED') THEN
        IF TG_TABLE_NAME = 'evidence_schemas' AND (NEW.schema_id IS DISTINCT FROM OLD.schema_id OR NEW.schema_version IS DISTINCT FROM OLD.schema_version OR NEW.definition_json IS DISTINCT FROM OLD.definition_json OR NEW.schema_digest IS DISTINCT FROM OLD.schema_digest) THEN
          RAISE EXCEPTION 'active or retired schema is immutable';
        END IF;
        IF TG_TABLE_NAME = 'evidence_profiles' AND (NEW.profile_id IS DISTINCT FROM OLD.profile_id OR NEW.profile_version IS DISTINCT FROM OLD.profile_version OR NEW.schema_id IS DISTINCT FROM OLD.schema_id OR NEW.schema_version IS DISTINCT FROM OLD.schema_version OR NEW.definition_json IS DISTINCT FROM OLD.definition_json OR NEW.profile_digest IS DISTINCT FROM OLD.profile_digest) THEN
          RAISE EXCEPTION 'active or retired profile is immutable';
        END IF;
      END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER release_evidence_schema_guard BEFORE UPDATE ON evidence_schemas FOR EACH ROW EXECUTE FUNCTION cc_release_schema_mutation_guard();
    CREATE TRIGGER release_evidence_profile_guard BEFORE UPDATE ON evidence_profiles FOR EACH ROW EXECUTE FUNCTION cc_release_schema_mutation_guard();
    CREATE OR REPLACE FUNCTION cc_release_append_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$;
    CREATE TRIGGER release_attestation_requirement_append_only BEFORE UPDATE OR DELETE ON evidence_attestation_requirements FOR EACH ROW EXECUTE FUNCTION cc_release_append_only();
    CREATE TRIGGER release_attestation_append_only BEFORE UPDATE OR DELETE ON evidence_attestations FOR EACH ROW EXECUTE FUNCTION cc_release_append_only();
    CREATE TRIGGER release_signing_key_event_append_only BEFORE UPDATE OR DELETE ON signing_key_events FOR EACH ROW EXECUTE FUNCTION cc_release_append_only();
    CREATE OR REPLACE FUNCTION cc_release_item_guard() RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE package_status text;
    BEGIN
      IF TG_OP = 'UPDATE' AND NEW.package_id IS DISTINCT FROM OLD.package_id THEN RAISE EXCEPTION 'EvidenceItem.package_id is immutable'; END IF;
      SELECT status INTO package_status FROM evidence_packages WHERE package_id = COALESCE(NEW.package_id, OLD.package_id);
      IF package_status IS DISTINCT FROM 'DRAFT' THEN RAISE EXCEPTION 'prepared EvidenceItem is immutable'; END IF;
      RETURN COALESCE(NEW, OLD);
    END $$;
    CREATE TRIGGER release_evidence_item_guard BEFORE INSERT OR UPDATE OR DELETE ON evidence_items FOR EACH ROW EXECUTE FUNCTION cc_release_item_guard();
    CREATE OR REPLACE FUNCTION cc_release_package_guard() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NOT ((OLD.status = NEW.status) OR (OLD.status = 'DRAFT' AND NEW.status IN ('PREPARED','CANCELLED')) OR (OLD.status = 'PREPARED' AND NEW.status IN ('CANCELLED','FINALIZED'))) THEN
        RAISE EXCEPTION 'invalid EvidencePackage state transition: % -> %', OLD.status, NEW.status;
      END IF;
      IF OLD.status IN ('PREPARED','FINALIZED','SUPERSEDED','CANCELLED') AND (
        NEW.series_id IS DISTINCT FROM OLD.series_id OR NEW.evidence_version IS DISTINCT FROM OLD.evidence_version OR NEW.previous_package_id IS DISTINCT FROM OLD.previous_package_id OR NEW.previous_manifest_digest IS DISTINCT FROM OLD.previous_manifest_digest OR NEW.evidence_schema_fk IS DISTINCT FROM OLD.evidence_schema_fk OR NEW.evidence_profile_fk IS DISTINCT FROM OLD.evidence_profile_fk OR NEW.canonicalization_scheme IS DISTINCT FROM OLD.canonicalization_scheme OR NEW.merkle_scheme IS DISTINCT FROM OLD.merkle_scheme OR NEW.leaf_count IS DISTINCT FROM OLD.leaf_count OR NEW.merkle_root IS DISTINCT FROM OLD.merkle_root OR NEW.manifest_json IS DISTINCT FROM OLD.manifest_json OR NEW.manifest_digest IS DISTINCT FROM OLD.manifest_digest OR NEW.prepared_at IS DISTINCT FROM OLD.prepared_at
      ) THEN RAISE EXCEPTION 'prepared package cryptographic fields are immutable'; END IF;
      IF OLD.status = 'PREPARED' AND NEW.status = 'FINALIZED' THEN
        IF (SELECT count(*) FROM evidence_attestation_requirements WHERE package_id=OLD.package_id) < 1 OR (SELECT count(*) FROM evidence_attestation_requirements r JOIN evidence_attestations a ON a.package_id=r.package_id AND a.organization_id=r.organization_id AND a.purpose=r.purpose AND a.status='VALID' WHERE r.package_id=OLD.package_id) <> (SELECT count(*) FROM evidence_attestation_requirements WHERE package_id=OLD.package_id) OR NEW.finalized_at IS NULL THEN
          RAISE EXCEPTION 'complete valid attestations and finalized_at are required';
        END IF;
      END IF;
      IF OLD.status IN ('FINALIZED','SUPERSEDED') AND NEW.finalized_at IS DISTINCT FROM OLD.finalized_at THEN RAISE EXCEPTION 'finalized_at is immutable'; END IF;
      IF OLD.status = 'SUPERSEDED' AND NEW.superseded_at IS DISTINCT FROM OLD.superseded_at THEN RAISE EXCEPTION 'superseded_at is immutable'; END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER release_evidence_package_guard BEFORE UPDATE ON evidence_packages FOR EACH ROW EXECUTE FUNCTION cc_release_package_guard();
    CREATE OR REPLACE FUNCTION cc_release_attestation_lifecycle_guard() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE s text; BEGIN SELECT status INTO s FROM evidence_packages WHERE package_id=NEW.package_id; IF s IS DISTINCT FROM 'PREPARED' THEN RAISE EXCEPTION 'attestation rows require PREPARED package'; END IF; RETURN NEW; END $$;
    CREATE TRIGGER release_attestation_requirement_lifecycle_guard BEFORE INSERT ON evidence_attestation_requirements FOR EACH ROW EXECUTE FUNCTION cc_release_attestation_lifecycle_guard();
    CREATE TRIGGER release_attestation_lifecycle_guard BEFORE INSERT ON evidence_attestations FOR EACH ROW EXECUTE FUNCTION cc_release_attestation_lifecycle_guard();
    """)

    op.execute("""
    CREATE OR REPLACE FUNCTION cc_release_key_guard() RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE org_code text;
    BEGIN
      SELECT code INTO org_code FROM organizations WHERE id=NEW.organization_id;
      IF NEW.key_role='certificate_issuer' AND org_code IS DISTINCT FROM 'ORG-REGULATOR' THEN RAISE EXCEPTION 'certificate issuer key must belong to regulator'; END IF;
      IF TG_OP='INSERT' THEN IF NEW.status='ACTIVE' AND NEW.activated_at IS NULL THEN RAISE EXCEPTION 'ACTIVE key requires activated_at'; END IF; RETURN NEW; END IF;
      IF NOT ((OLD.status=NEW.status) OR (OLD.status='PENDING' AND NEW.status='ACTIVE') OR (OLD.status='ACTIVE' AND NEW.status IN ('RETIRED','REVOKED')) OR (OLD.status='RETIRED' AND NEW.status='REVOKED')) THEN RAISE EXCEPTION 'invalid signing key transition: % -> %', OLD.status, NEW.status; END IF;
      IF OLD.status IN ('ACTIVE','RETIRED','REVOKED') AND (NEW.organization_id IS DISTINCT FROM OLD.organization_id OR NEW.key_id IS DISTINCT FROM OLD.key_id OR NEW.ethereum_address IS DISTINCT FROM OLD.ethereum_address OR NEW.public_key IS DISTINCT FROM OLD.public_key OR NEW.fingerprint IS DISTINCT FROM OLD.fingerprint OR NEW.key_role IS DISTINCT FROM OLD.key_role OR NEW.algorithm IS DISTINCT FROM OLD.algorithm OR NEW.curve IS DISTINCT FROM OLD.curve OR NEW.signing_scheme IS DISTINCT FROM OLD.signing_scheme OR NEW.valid_from IS DISTINCT FROM OLD.valid_from) THEN RAISE EXCEPTION 'activated signing key identity is immutable'; END IF;
      IF OLD.status='PENDING' AND NEW.status='ACTIVE' AND NEW.activated_at IS NULL THEN RAISE EXCEPTION 'activation requires activated_at'; END IF;
      IF OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at THEN RAISE EXCEPTION 'activated_at is immutable'; END IF;
      IF OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at THEN RAISE EXCEPTION 'retired_at is immutable'; END IF;
      IF OLD.status IN ('ACTIVE','RETIRED','REVOKED') AND OLD.valid_until IS NOT NULL AND NEW.valid_until IS NULL THEN RAISE EXCEPTION 'finite valid_until cannot become NULL'; END IF;
      IF OLD.status IN ('ACTIVE','RETIRED','REVOKED') AND NEW.valid_until IS NOT NULL AND OLD.valid_until IS NOT NULL AND NEW.valid_until > OLD.valid_until THEN RAISE EXCEPTION 'valid_until cannot increase'; END IF;
      IF OLD.status='ACTIVE' AND NEW.status='ACTIVE' AND NEW.valid_until IS DISTINCT FROM OLD.valid_until THEN RAISE EXCEPTION 'ACTIVE valid_until is lifecycle-managed'; END IF;
      IF OLD.status='REVOKED' AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at OR NEW.revocation_effective_at IS DISTINCT FROM OLD.revocation_effective_at OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason) THEN RAISE EXCEPTION 'revocation metadata is immutable'; END IF;
      IF OLD.status='ACTIVE' AND NEW.status='RETIRED' AND (NEW.retired_at IS NULL OR NEW.valid_until IS NULL OR NEW.valid_until > NEW.retired_at) THEN RAISE EXCEPTION 'retirement requires valid cutoff'; END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER release_signing_key_guard BEFORE INSERT OR UPDATE ON organization_signing_keys FOR EACH ROW EXECUTE FUNCTION cc_release_key_guard();
    CREATE OR REPLACE FUNCTION cc_release_purpose_guard() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE s text; r text; BEGIN SELECT status,key_role INTO s,r FROM organization_signing_keys WHERE id=COALESCE(NEW.signing_key_id,OLD.signing_key_id); IF s IS DISTINCT FROM 'PENDING' THEN RAISE EXCEPTION 'purpose policy is immutable after key activation'; END IF; IF (r='business' AND COALESCE(NEW.purpose,OLD.purpose) NOT IN ('evidence.assert','handover.offer','handover.accept')) OR (r='certificate_issuer' AND COALESCE(NEW.purpose,OLD.purpose) NOT IN ('certificate.issue','certificate.status')) THEN RAISE EXCEPTION 'purpose is not allowed for key role'; END IF; RETURN COALESCE(NEW,OLD); END $$;
    CREATE TRIGGER release_signing_key_purpose_guard BEFORE INSERT OR UPDATE OR DELETE ON organization_signing_key_purposes FOR EACH ROW EXECUTE FUNCTION cc_release_purpose_guard();
    """)


def remove_phase_guards(op) -> None:
    op.execute("""
    DROP TRIGGER IF EXISTS release_signing_key_purpose_guard ON organization_signing_key_purposes;
    DROP TRIGGER IF EXISTS release_signing_key_guard ON organization_signing_keys;
    DROP TRIGGER IF EXISTS release_attestation_lifecycle_guard ON evidence_attestations;
    DROP TRIGGER IF EXISTS release_attestation_requirement_lifecycle_guard ON evidence_attestation_requirements;
    DROP TRIGGER IF EXISTS release_evidence_package_guard ON evidence_packages;
    DROP TRIGGER IF EXISTS release_evidence_item_guard ON evidence_items;
    DROP TRIGGER IF EXISTS release_signing_key_event_append_only ON signing_key_events;
    DROP TRIGGER IF EXISTS release_attestation_append_only ON evidence_attestations;
    DROP TRIGGER IF EXISTS release_attestation_requirement_append_only ON evidence_attestation_requirements;
    DROP TRIGGER IF EXISTS release_evidence_profile_guard ON evidence_profiles;
    DROP TRIGGER IF EXISTS release_evidence_schema_guard ON evidence_schemas;
    DROP FUNCTION IF EXISTS cc_release_purpose_guard() CASCADE;
    DROP FUNCTION IF EXISTS cc_release_key_guard() CASCADE;
    DROP FUNCTION IF EXISTS cc_release_attestation_lifecycle_guard() CASCADE;
    DROP FUNCTION IF EXISTS cc_release_package_guard() CASCADE;
    DROP FUNCTION IF EXISTS cc_release_item_guard() CASCADE;
    DROP FUNCTION IF EXISTS cc_release_append_only() CASCADE;
    DROP FUNCTION IF EXISTS cc_release_schema_mutation_guard() CASCADE;
    """)


