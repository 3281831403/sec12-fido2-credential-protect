"""Public smoke tests for FIDO2 credential protection."""

from __future__ import annotations

import json

import pytest

from credprotect import (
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

NOW = "2026-06-01T00:00:00Z"
AAGUID = "00112233-4455-6677-8899-aabbccddeeff"
CRED = "Y3JlZC1pZC0wMTIzNDU2Nw"


def request(**over):
    body = {
        "rp_id": "example.org",
        "user_id": "dXNlcjE",
        "credProtect": 3,
        "require_resident_key": True,
        "user_verification": "required",
        "min_pin_length": 6,
        "exclude_credentials": ["cred-a"],
    }
    body.update(over)
    return json.dumps(body)


def authenticator(**over):
    body = {
        "rp_id": "example.org",
        "flags": 77,
        "sign_count": 7,
        "aaguid": AAGUID,
        "credential_id": CRED,
        "max_pin_length": 8,
        "supports_resident_key": True,
        "extensions": {"credProtect": 3},
    }
    body.update(over)
    return json.dumps(body)


def test_request_shape_and_levels() -> None:
    parsed = parse_request(request())
    assert parsed["rp_id"] == "example.org"
    assert parsed["credProtect"] == 3
    assert parsed["exclude_credentials"] == ("cred-a",)
    for broken in (
        request(rp_id="Example.org"),
        request(rp_id="example"),
        request(user_id="dXNlcjE="),
        request(credProtect=4),
        request(credProtect=0),
        request(credProtect=True),
        request(user_verification="sometimes"),
        request(min_pin_length=3),
        request(exclude_credentials=["a", "b", "c", "d", "e", "f"]),
        request(exclude_credentials=["cred-a", "cred-a"]),
    ):
        with pytest.raises(ValueError):
            parse_request(broken)


def test_flag_byte_and_authenticator_identity() -> None:
    state = decode_flags(69)
    assert state == {"up": True, "uv": True, "be": False, "bs": False,
                     "at": True, "ed": False}
    assert check_backup_flags(69)["state"] == "ok"
    assert check_backup_flags(81)["reason"] == "backup_flags"
    parsed = parse_authenticator(authenticator())
    assert parsed["credential_id"] == CRED
    assert parsed["aaguid"] == AAGUID
    for broken in (
        authenticator(flags=256),
        authenticator(flags=-1),
        authenticator(aaguid="00112233-4455-6677-8899-aabbccddeefg"),
        authenticator(aaguid="00112233445566778899aabbccddeeff"),
        authenticator(credential_id=CRED + "="),
        authenticator(credential_id="Y3JlZC1pZC0wMTIzNDU2"),
        authenticator(max_pin_length=3),
        authenticator(supports_resident_key="yes"),
    ):
        with pytest.raises(ValueError):
            parse_authenticator(broken)


def test_policy_binds_request_to_authenticator() -> None:
    req = parse_request(request())
    good = parse_authenticator(authenticator())
    assert policy_allows(req, good)["state"] == "ok"
    assert policy_allows(req, parse_authenticator(authenticator(rp_id="other.example.org")))[
        "reason"
    ] == "rp_mismatch"
    assert policy_allows(req, parse_authenticator(authenticator(flags=68)))["reason"] == (
        "user_presence"
    )
    assert policy_allows(req, parse_authenticator(authenticator(flags=73)))["reason"] == (
        "uv_required"
    )
    assert policy_allows(req, parse_authenticator(authenticator(supports_resident_key=False)))[
        "reason"
    ] == "rk_unavailable"
    assert policy_allows(req, parse_authenticator(authenticator(max_pin_length=5)))["reason"] == (
        "pin_policy"
    )
    relaxed = parse_request(request(min_pin_length=None))
    assert policy_allows(relaxed, good)["state"] == "ok"


def test_extension_level_and_effective_protection() -> None:
    req = parse_request(request())
    auth = parse_authenticator(authenticator(extensions={"credProtect": 2}))
    assert credential_protect_level({"credProtect": 2}) == 2
    assert credential_protect_level({}) == 1
    assert credential_protect_level(None) == 1
    with pytest.raises(ValueError):
        credential_protect_level({"credProtect": 4})
    with pytest.raises(ValueError):
        credential_protect_level({"credProtect": 2, "other": 1})
    record = build_credential(req, auth, NOW)
    assert record["protection"] == 3
    assert record["created"] == NOW
    assert record["resident"] is True
    lowered = build_credential(parse_request(request(credProtect=1)),
                               parse_authenticator(authenticator(extensions={"credProtect": 3})), NOW)
    assert lowered["protection"] == 3
    refused = make_credential(request(), authenticator(flags=69,
                                                       extensions={"credProtect": 2}), NOW)
    assert refused["stages"] == ["parse", "attest", "policy", "enforce"]
    assert refused["credential_id"] == ""


def test_credential_walks_every_stage() -> None:
    accepted = make_credential(request(), authenticator(), NOW)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "register"
    assert accepted["stages"] == list(STAGES)
    assert accepted["credential_id"] == CRED
    assert accepted["protection"] == 3
    assert accepted["record"]["rp_id"] == "example.org"
    assert make_credential(request(), authenticator(), NOW) == accepted
    downgraded = make_credential(request(), authenticator(
        flags=69, extensions={"credProtect": 1}), NOW)
    assert downgraded["stage"] == "enforce"
    assert downgraded["reason"] == "protect_downgrade"
    assert downgraded["stages"] == ["parse", "attest", "policy", "enforce"]
    assert downgraded["credential_id"] == ""
    assert downgraded["record"] == {}
    broken = make_credential("{", authenticator(), NOW)
    assert broken["stage"] == "parse"
    assert broken["stages"] == ["parse"]