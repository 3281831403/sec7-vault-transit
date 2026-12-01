"""Vault transit style envelope encryption, rotation and rewrap."""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import hmac

STAGES = ("pending", "key-loaded", "encoded", "sealed", "committed")


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str):
    if not isinstance(text, str):
        return None
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None


def parse_keyring(raw):
    """Validate a keyring document and return a canonical copy."""
    if not isinstance(raw, dict):
        return None
    keys = raw.get("keys")
    if not isinstance(keys, dict) or not keys:
        return None
    out = {}
    for name, entry in keys.items():
        if not isinstance(name, str) or not name or not isinstance(entry, dict):
            return None
        versions = entry.get("versions")
        if not isinstance(versions, dict) or not versions:
            return None
        clean = {}
        for version_key, payload in versions.items():
            if isinstance(version_key, int) and not isinstance(version_key, bool):
                number = version_key
            elif isinstance(version_key, str) and version_key.isascii() and version_key.isdigit():
                number = int(version_key)
            else:
                return None
            if number < 1 or not isinstance(payload, dict):
                return None
            if number in clean:
                return None
            material = payload.get("material")
            if not isinstance(material, str) or not material:
                return None
            created = payload.get("created", 0)
            if not isinstance(created, int) or isinstance(created, bool):
                return None
            clean[number] = {"material": material, "created": created}
        minimum = entry.get("min_decryption_version")
        if not isinstance(minimum, int) or isinstance(minimum, bool) or minimum < 1:
            return None
        if minimum > max(clean):
            return None
        ordered = {str(number): clean[number] for number in sorted(clean)}
        out[name] = {"versions": ordered, "min_decryption_version": minimum}
    return {"keys": out}


def canonical_context(context):
    """Encode an AAD context mapping as sorted key=value pairs."""
    if context is None:
        return ""
    if not isinstance(context, dict):
        return None
    if not all(isinstance(key, str) for key in context):
        return None
    parts = []
    for key in sorted(context):
        value = context[key]
        if not isinstance(value, str):
            return None
        if not key or ";" in key or "=" in key or ";" in value:
            return None
        parts.append(key + "=" + value)
    blob = ";".join(parts)
    if len(blob) > 256:
        return None
    return blob


def _latest(entry):
    versions = entry.get("versions")
    if not isinstance(versions, dict) or not versions:
        return None
    numbers = []
    for version_key in versions:
        try:
            numbers.append(int(version_key))
        except (TypeError, ValueError):
            return None
    return max(numbers)


def _find_version(entry, version):
    versions = entry.get("versions")
    if not isinstance(versions, dict):
        return None
    for version_key, payload in versions.items():
        try:
            if int(version_key) == version:
                return payload
        except (TypeError, ValueError):
            continue
    return None


def _keystream(material, nonce, length):
    blocks = []
    counter = 0
    while sum(len(block) for block in blocks) < length:
        blocks.append(hashlib.sha256(material.encode("utf-8") + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _tag(material, context, version, nonce, ciphertext):
    blob = "|".join([str(version), context, nonce.hex(), ciphertext.hex()])
    return hmac.new(material.encode("utf-8"), blob.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def _encrypt(keyring, key_name, plaintext, context):
    if not isinstance(keyring, dict) or not isinstance(key_name, str) or not isinstance(plaintext, str):
        return None
    keys = keyring.get("keys")
    if not isinstance(keys, dict):
        return None
    entry = keys.get(key_name)
    if not isinstance(entry, dict):
        return None
    aad = canonical_context(context)
    if aad is None:
        return None
    version = _latest(entry)
    if version is None:
        return None
    chosen = _find_version(entry, version)
    if not isinstance(chosen, dict):
        return None
    material = chosen.get("material")
    if not isinstance(material, str) or not material:
        return None
    nonce = hashlib.sha256((material + "|" + aad + "|" + plaintext).encode("utf-8")).digest()[:12]
    data = plaintext.encode("utf-8")
    stream = _keystream(material, nonce, len(data))
    ciphertext = bytes(left ^ right for left, right in zip(data, stream))
    tag = _tag(material, aad, version, nonce, ciphertext)
    return "vault:v{}:{}:{}:{}".format(version, _b64encode(nonce), _b64encode(ciphertext), tag)


def encrypt(keyring, key_name, plaintext, context=None):
    """Encrypt plaintext under the newest key version with AAD binding."""
    return _encrypt(keyring, key_name, plaintext, context)


def decrypt(keyring, key_name, token, context=None):
    """Decrypt a transit token after version, AAD and tag checks."""
    if not isinstance(keyring, dict) or not isinstance(key_name, str) or not isinstance(token, str):
        return None
    keys = keyring.get("keys")
    if not isinstance(keys, dict):
        return None
    entry = keys.get(key_name)
    if not isinstance(entry, dict):
        return None
    parts = token.split(":")
    if len(parts) != 5 or parts[0] != "vault":
        return None
    version_text = parts[1]
    if not version_text.startswith("v"):
        return None
    try:
        version = int(version_text[1:])
    except ValueError:
        return None
    if version_text != "v" + str(version):
        return None
    minimum = entry.get("min_decryption_version")
    if not isinstance(minimum, int) or isinstance(minimum, bool):
        return None
    if version < minimum:
        return None
    chosen = _find_version(entry, version)
    if not isinstance(chosen, dict):
        return None
    material = chosen.get("material")
    if not isinstance(material, str) or not material:
        return None
    nonce = _b64decode(parts[2])
    ciphertext = _b64decode(parts[3])
    if nonce is None or ciphertext is None:
        return None
    aad = canonical_context(context)
    if aad is None:
        return None
    if len(nonce) != 12:
        return None
    expected = _tag(material, aad, version, nonce, ciphertext)
    supplied = parts[4]
    if not supplied.isascii() or not hmac.compare_digest(supplied, expected):
        return None
    stream = _keystream(material, nonce, len(ciphertext))
    data = bytes(left ^ right for left, right in zip(ciphertext, stream))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def rewrap(keyring, key_name, token, context=None):
    """Re-encrypt an existing token under the newest key version."""
    plaintext = decrypt(keyring, key_name, token, context)
    if plaintext is None:
        return None
    return _encrypt(keyring, key_name, plaintext, context)


def rotate(keyring, key_name, material):
    """Append a new key version without raising the decryption floor."""
    if not isinstance(keyring, dict) or not isinstance(key_name, str):
        return None
    keys = keyring.get("keys")
    if not isinstance(keys, dict):
        return None
    entry = keys.get(key_name)
    if not isinstance(entry, dict) or not isinstance(entry.get("versions"), dict):
        return None
    if not entry["versions"]:
        return None
    if not isinstance(material, str) or not material:
        return None
    latest = _latest(entry)
    if latest is None:
        return None
    rotated = copy.deepcopy(keyring)
    rotated["keys"][key_name]["versions"][str(latest + 1)] = {
        "material": material,
        "created": 0,
    }
    return rotated


def new_session():
    """Create a fresh transit operation context at the pending stage."""
    return {
        "stage": "pending",
        "keyring": None,
        "token": None,
        "seal": None,
        "result": None,
        "audit": [],
        "checkpoint": {},
        "_history": [],
    }


def _snapshot(session):
    return {
        "stage": session["stage"],
        "keyring": copy.deepcopy(session["keyring"]),
        "token": session["token"],
        "seal": session["seal"],
        "result": copy.deepcopy(session["result"]),
    }


def _restore(session, snapshot):
    session["stage"] = snapshot["stage"]
    session["keyring"] = copy.deepcopy(snapshot["keyring"])
    session["token"] = snapshot["token"]
    session["seal"] = snapshot["seal"]
    session["result"] = copy.deepcopy(snapshot["result"])


def advance(session, stage, payload=None):
    """Move exactly one stage forward along the transit pipeline."""
    if not isinstance(session, dict) or stage not in STAGES:
        return False
    current_stage = session.get("stage", "pending")
    if current_stage not in STAGES:
        session.setdefault("audit", []).append("out-of-order:" + str(stage))
        return False
    current = STAGES.index(current_stage)
    if STAGES.index(stage) != current + 1:
        session.setdefault("audit", []).append("out-of-order:" + stage)
        return False
    if stage == "key-loaded":
        if not isinstance(payload, dict) or not isinstance(payload.get("keys"), dict):
            return False
    elif stage == "encoded":
        if not isinstance(payload, str) or not payload:
            return False
    elif stage == "sealed":
        if not isinstance(payload, str) or not payload:
            return False
    elif stage == "committed":
        if not isinstance(payload, dict):
            return False
    history = session.get("_history")
    if not isinstance(history, list):
        history = []
        session["_history"] = history
    snapshot = _snapshot(session)
    history.append(snapshot)
    session["checkpoint"] = snapshot
    if stage == "key-loaded":
        session["keyring"] = copy.deepcopy(payload)
    elif stage == "encoded":
        session["token"] = payload
    elif stage == "sealed":
        session["seal"] = payload
    elif stage == "committed":
        session["result"] = copy.deepcopy(payload)
    session["stage"] = stage
    session.setdefault("audit", []).append("stage:" + stage)
    return True


def abort(session, reason="abort"):
    """Restore the state captured before the last completed stage."""
    if not isinstance(session, dict):
        return None
    history = session.get("_history")
    if isinstance(history, list) and history:
        _restore(session, history.pop())
        session["checkpoint"] = history[-1] if history else {}
    else:
        _restore(
            session,
            {"stage": "pending", "keyring": None, "token": None, "seal": None, "result": None},
        )
        session["checkpoint"] = {}
    session.setdefault("audit", []).append("abort:" + str(reason))
    return session
