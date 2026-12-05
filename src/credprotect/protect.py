"""FIDO2 credential protection levels and policy enforcement.

A make credential request names a relying party, an opaque user handle, a
credential protection level, a resident key preference, a user verification
requirement, an optional minimum PIN length and an exclusion list.  The
authenticator answer names the same relying party, the flag byte, a signature
counter, the authenticator identifier, the credential identifier, its maximum
PIN length and an extension map.  The protection level is one, two or three;
three demands a performed user verification, the backup state bit may not stand
without the backup eligible bit, a resident key must be supported, and the
requested minimum PIN length may not exceed the authenticator maximum.  The
extension map may only raise the protection level.  The walk is parse, attest,
policy, enforce and register; a refusal keeps the stages already walked and
hands back no credential.
"""

from __future__ import annotations

import base64
import binascii
import json
import re

ERROR = "invalid make credential"
STAGES = ("parse", "attest", "policy", "enforce", "register")
RP_PATTERN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
AAGUID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
EXCLUDE_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,32}")
B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
FLAG_UP = 1
FLAG_UV = 4
FLAG_BE = 8
FLAG_BS = 16
FLAG_AT = 64
FLAG_ED = 128
LEVELS = (1, 2, 3)


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _unb64(text):
    if not text or "=" in text or len(text) % 4 == 1:
        raise ValueError(ERROR)
    if any(char not in B64U for char in text):
        raise ValueError(ERROR)
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != text:
        raise ValueError(ERROR)
    return raw


def _pairs(pairs):
    seen = set()
    for name, _ in pairs:
        if name in seen:
            raise ValueError(ERROR)
        seen.add(name)
    return dict(pairs)


def decode_flags(flags):
    """Split the authenticator flag byte."""
    if type(flags) is not int or not 0 <= flags <= 255:
        raise ValueError(ERROR)
    return {
        "up": bool(flags & FLAG_UP),
        "uv": bool(flags & FLAG_UV),
        "be": bool(flags & FLAG_BE),
        "bs": bool(flags & FLAG_BS),
        "at": bool(flags & FLAG_AT),
        "ed": bool(flags & FLAG_ED),
    }


def check_backup_flags(flags):
    """The backup state bit must not stand without the eligible bit."""
    result = {"state": "rejected", "reason": ""}
    state = decode_flags(flags)
    if state["bs"] and not state["be"]:
        result["reason"] = "backup_flags"
        return result
    result["state"] = "ok"
    return result


def credential_protect_level(extensions):
    """Read the protection level from the extension map."""
    if extensions is None:
        return 1
    if not isinstance(extensions, dict) or set(extensions) - {"credProtect"}:
        raise ValueError(ERROR)
    level = extensions.get("credProtect", 1)
    if type(level) is not int or not 1 <= level <= 3:
        raise ValueError(ERROR)
    return level


def parse_request(text):
    """Read one make credential request."""
    body = _text(text, 4000)
    try:
        value = json.loads(body, object_pairs_hook=_pairs)
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    allowed = {"rp_id", "user_id", "credProtect", "require_resident_key",
               "user_verification", "min_pin_length", "exclude_credentials"}
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError(ERROR)
    for field in ("rp_id", "user_id", "credProtect", "user_verification"):
        if field not in value:
            raise ValueError(ERROR)
    rp_id = _text(value["rp_id"], 253)
    if not RP_PATTERN.fullmatch(rp_id) or rp_id.count(".") > 9:
        raise ValueError(ERROR)
    user = _unb64(_text(value["user_id"], 200))
    if not 1 <= len(user) <= 64:
        raise ValueError(ERROR)
    level = value["credProtect"]
    if type(level) is not int or level not in LEVELS:
        raise ValueError(ERROR)
    if value["user_verification"] not in ("required", "preferred", "discouraged"):
        raise ValueError(ERROR)
    resident = value.get("require_resident_key", False)
    if type(resident) is not bool:
        raise ValueError(ERROR)
    minimum = value.get("min_pin_length")
    if minimum is not None and (type(minimum) is not int or not 4 <= minimum <= 63):
        raise ValueError(ERROR)
    excluded = value.get("exclude_credentials", [])
    if not isinstance(excluded, list) or len(excluded) > 5:
        raise ValueError(ERROR)
    names = set()
    for name in excluded:
        if not isinstance(name, str) or not EXCLUDE_PATTERN.fullmatch(name) \
                or name in names:
            raise ValueError(ERROR)
        names.add(name)
    return {
        "rp_id": rp_id,
        "user_id": value["user_id"],
        "credProtect": level,
        "require_resident_key": resident,
        "user_verification": value["user_verification"],
        "min_pin_length": minimum,
        "exclude_credentials": tuple(excluded),
    }


def parse_authenticator(text):
    """Read the authenticator answer."""
    body = _text(text, 4000)
    try:
        value = json.loads(body, object_pairs_hook=_pairs)
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    allowed = {"rp_id", "flags", "sign_count", "aaguid", "credential_id",
               "max_pin_length", "extensions", "supports_resident_key"}
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError(ERROR)
    for field in ("rp_id", "flags", "sign_count", "aaguid", "credential_id"):
        if field not in value:
            raise ValueError(ERROR)
    rp_id = _text(value["rp_id"], 253)
    if not RP_PATTERN.fullmatch(rp_id):
        raise ValueError(ERROR)
    flags = decode_flags(value["flags"])
    if type(value["sign_count"]) is not int or value["sign_count"] < 0:
        raise ValueError(ERROR)
    aaguid = _text(value["aaguid"], 36)
    if not AAGUID_PATTERN.fullmatch(aaguid):
        raise ValueError(ERROR)
    credential = _text(value["credential_id"], 2000)
    raw = _unb64(credential)
    if not 16 <= len(raw) <= 2048:
        raise ValueError(ERROR)
    maximum = value.get("max_pin_length", 63)
    if type(maximum) is not int or not 4 <= maximum <= 63:
        raise ValueError(ERROR)
    resident = value.get("supports_resident_key", False)
    if type(resident) is not bool:
        raise ValueError(ERROR)
    return {
        "rp_id": rp_id,
        "flags": flags,
        "sign_count": value["sign_count"],
        "aaguid": aaguid,
        "credential_id": credential,
        "max_pin_length": maximum,
        "supports_resident_key": resident,
        "extensions": value.get("extensions", {}),
    }


def policy_allows(request, authenticator):
    """Apply the request policy to the authenticator answer."""
    result = {"state": "rejected", "reason": ""}
    if request["rp_id"] != authenticator["rp_id"]:
        result["reason"] = "rp_mismatch"
        return result
    flags = authenticator["flags"]
    if not flags["up"]:
        result["reason"] = "user_presence"
        return result
    if flags["bs"] and not flags["be"]:
        result["reason"] = "backup_flags"
        return result
    level = request["credProtect"]
    if level == 3 and not flags["uv"]:
        result["reason"] = "uv_required"
        return result
    if request["require_resident_key"] and not authenticator["supports_resident_key"]:
        result["reason"] = "rk_unavailable"
        return result
    minimum = request["min_pin_length"]
    if minimum is not None and minimum > authenticator["max_pin_length"]:
        result["reason"] = "pin_policy"
        return result
    result["state"] = "ok"
    return result


def build_credential(request, authenticator, now):
    """Compose the credential record."""
    effective = max(request["credProtect"], credential_protect_level(authenticator["extensions"]))
    return {
        "credential_id": authenticator["credential_id"],
        "rp_id": request["rp_id"],
        "user_id": request["user_id"],
        "protection": effective,
        "resident": request["require_resident_key"],
        "created": str(now),
    }


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["credential_id"] = ""
    result["protection"] = 0
    result["record"] = {}
    return result


def make_credential(request_text, authenticator_text, now):
    """Walk parse, attest, policy, enforce and register."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "credential_id": "",
        "protection": 0,
        "record": {},
    }
    try:
        request = parse_request(request_text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_request")
    try:
        authenticator = parse_authenticator(authenticator_text)
    except (TypeError, ValueError):
        return _reject(result, "attest", "malformed_authenticator")
    result["credential_id"] = authenticator["credential_id"]
    verdict = policy_allows(request, authenticator)
    if verdict["state"] != "ok":
        return _reject(result, "policy", verdict["reason"])
    try:
        extension = credential_protect_level(authenticator["extensions"])
    except (TypeError, ValueError):
        return _reject(result, "enforce", "malformed_extension")
    if extension < request["credProtect"]:
        return _reject(result, "enforce", "protect_downgrade")
    try:
        record = build_credential(request, authenticator, now)
    except (TypeError, ValueError):
        return _reject(result, "register", "cannot_register")
    result.update(
        state="accepted",
        stage="register",
        stages=list(STAGES),
        credential_id=record["credential_id"],
        protection=record["protection"],
        record=record,
    )
    return result
