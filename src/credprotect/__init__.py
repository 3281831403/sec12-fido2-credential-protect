"""Public interface for the sec12-fido2-credential-protect exercise."""

from .protect import (
    STAGES,
    build_credential,
    check_backup_flags,
    credential_protect_level,
    decode_flags,
    make_credential,
    parse_authenticator,
    parse_request,
    policy_allows,
)

__all__ = [
    "STAGES",
    "build_credential",
    "check_backup_flags",
    "credential_protect_level",
    "decode_flags",
    "make_credential",
    "parse_authenticator",
    "parse_request",
    "policy_allows",
]