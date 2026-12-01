"""Vault transit style envelope encryption, rotation and rewrap."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac

STAGES = ("pending", "key-loaded", "encoded", "sealed", "committed")
_SESSION_FIELDS = ("keyring", "token", "seal", "result")
_HEXDIGITS = frozenset("0123456789abcdef")


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str):
    if not isinstance(text, str):
        return None
    if text == "":
        # An empty segment is valid for an empty ciphertext; an empty nonce
        # is still rejected downstream by the length check.
        return b""
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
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
            if (
                not isinstance(version_key, str)
                or not version_key
                or not all("0" <= char <= "9" for char in version_key)
            ):
                return None
            number = int(version_key)
            # Positive integers only, and the key must already be canonical
            # so that "1" and "01" cannot collide.
            if number < 1 or version_key != str(number) or number in clean:
                return None
            if not isinstance(payload, dict):
                return None
            material = payload.get("material")
            if not isinstance(material, str) or not material:
                return None
            created = payload.get("created")
            if not isinstance(created, int) or isinstance(created, bool):
                return None
            clean[number] = {"material": material, "created": created}
        ordered = {str(number): clean[number] for number in sorted(clean)}
        maximum = max(clean)
        minimum = entry.get("min_decryption_version")
        if not isinstance(minimum, int) or isinstance(minimum, bool):
            return None
        if minimum < 1 or minimum > maximum:
            return None
        out[name] = {"versions": ordered, "min_decryption_version": minimum}
    return {"keys": out}


def canonical_context(context):
    """Encode an AAD context mapping as sorted key=value pairs."""
    if context is None:
        return ""
    if not isinstance(context, dict):
        return None
    pairs = []
    for key, value in context.items():
        if not isinstance(key, str) or not isinstance(value, str):
            return None
        if not key or ";" in key or "=" in key or ";" in value:
            return None
        pairs.append((key, value))
    pairs.sort(key=lambda pair: pair[0])
    blob = ";".join(key + "=" + value for key, value in pairs)
    if len(blob) > 256:
        return None
    return blob


def _latest(entry):
    return max(int(version) for version in entry["versions"])


def _keystream(material, nonce, length):
    blocks = []
    counter = 0
    while sum(len(block) for block in blocks) < length:
        blocks.append(hashlib.sha256(material.encode("utf-8") + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _tag(material, aad, nonce, ciphertext):
    # The tag is keyed on the canonical AAD, so tampering with any context
    # entry (or reordering the encoding) invalidates the seal.
    blob = "|".join([aad, nonce.hex(), ciphertext.hex()])
    return hmac.new(material.encode("utf-8"), blob.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def _encrypt(keyring, key_name, plaintext, context, version=None):
    if not isinstance(keyring, dict) or not isinstance(key_name, str) or not isinstance(plaintext, str):
        return None
    entry = (keyring.get("keys") or {}).get(key_name)
    if not isinstance(entry, dict):
        return None
    aad = canonical_context(context)
    if aad is None:
        return None
    if version is None:
        version = _latest(entry)
    chosen = entry["versions"].get(str(version))
    if not isinstance(chosen, dict):
        return None
    material = chosen["material"]
    nonce = hashlib.sha256((material + "|" + aad + "|" + plaintext).encode("utf-8")).digest()[:12]
    data = plaintext.encode("utf-8")
    stream = _keystream(material, nonce, len(data))
    ciphertext = bytes(left ^ right for left, right in zip(data, stream))
    tag = _tag(material, aad, nonce, ciphertext)
    return "vault:v{}:{}:{}:{}".format(version, _b64encode(nonce), _b64encode(ciphertext), tag)


def encrypt(keyring, key_name, plaintext, context=None):
    """Encrypt plaintext under the newest key version with AAD binding."""
    return _encrypt(keyring, key_name, plaintext, context)


def decrypt(keyring, key_name, token, context=None):
    """Decrypt a transit token after version, AAD and tag checks."""
    if not isinstance(keyring, dict) or not isinstance(key_name, str) or not isinstance(token, str):
        return None
    entry = (keyring.get("keys") or {}).get(key_name)
    if not isinstance(entry, dict):
        return None
    parts = token.split(":")
    if len(parts) != 5 or parts[0] != "vault":
        return None
    version_text = parts[1]
    if not version_text.startswith("v"):
        return None
    version_digits = version_text[1:]
    if not version_digits or not all("0" <= char <= "9" for char in version_digits):
        return None
    version = int(version_digits)
    # The token version must be a known ring version and must not be below
    # the decryption floor; older ciphertexts otherwise stay readable.
    if str(version) not in entry["versions"] or version < entry["min_decryption_version"]:
        return None
    chosen = entry["versions"][str(version)]
    material = chosen["material"]
    nonce = _b64decode(parts[2])
    ciphertext = _b64decode(parts[3])
    if nonce is None or ciphertext is None or len(nonce) != 12:
        return None
    label = parts[4]
    if len(label) != 32 or any(char not in _HEXDIGITS for char in label):
        return None
    aad = canonical_context(context)
    if aad is None:
        return None
    expected = _tag(material, aad, nonce, ciphertext)
    if not hmac.compare_digest(label, expected):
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
    """Append a new key version without mutating the input or raising the floor."""
    if not isinstance(keyring, dict) or not isinstance(key_name, str):
        return None
    entry = (keyring.get("keys") or {}).get(key_name)
    if not isinstance(entry, dict) or not isinstance(entry.get("versions"), dict):
        return None
    if not isinstance(material, str) or not material:
        return None
    rotated = copy.deepcopy(keyring)
    target = rotated["keys"][key_name]
    new_version = _latest(target) + 1
    target["versions"][str(new_version)] = {"material": material, "created": 0}
    # min_decryption_version is deliberately left untouched.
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
    current = STAGES.index(session.get("stage", "pending"))
    if STAGES.index(stage) != current + 1:
        session["audit"].append("out-of-order:" + stage)
        return False
    if stage == "key-loaded":
        if not isinstance(payload, dict) or "keys" not in payload:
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
    # Checkpoint the state *before* the transition so abort can roll back.
    session["checkpoint"] = _snapshot(session)
    if stage == "key-loaded":
        session["keyring"] = copy.deepcopy(payload)
    elif stage == "encoded":
        session["token"] = payload
    elif stage == "sealed":
        session["seal"] = payload
    elif stage == "committed":
        session["result"] = copy.deepcopy(payload)
    session["stage"] = stage
    session["audit"].append("stage:" + stage)
    return True


def abort(session, reason="abort"):
    """Restore the checkpoint recorded before the last stage."""
    if not isinstance(session, dict):
        return None
    checkpoint = session.get("checkpoint")
    if checkpoint:
        _restore(session, checkpoint)
    else:
        # No stage ever committed: fall back to the pristine pending state.
        _restore(session, {"stage": "pending", "keyring": None, "token": None, "seal": None, "result": None})
    session["audit"].append("abort:" + str(reason))
    return session
