class EvidenceProtocolError(ValueError):
    """Base class for fail-closed Evidence Protocol errors."""


class NormalizationError(EvidenceProtocolError):
    pass


class CanonicalizationError(EvidenceProtocolError):
    pass


class SchemaValidationError(EvidenceProtocolError):
    pass


class InvalidEvidencePath(SchemaValidationError):
    pass


class InvalidDecimal(NormalizationError):
    pass


class InvalidTimestamp(NormalizationError):
    pass


class InvalidDigest(NormalizationError):
    pass


class InvalidSalt(EvidenceProtocolError):
    pass


class MerkleProofError(EvidenceProtocolError):
    pass


class ManifestValidationError(SchemaValidationError):
    pass
