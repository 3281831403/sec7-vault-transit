"""Public smoke tests for transit envelope encryption."""

from __future__ import annotations

from vtransit import (
    abort,
    advance,
    canonical_context,
    encrypt,
    new_session,
    parse_keyring,
    rewrap,
    rotate,
)


def _keyring(minimum=1):
    return {
        "keys": {
            "app": {
                "versions": {
                    "1": {"material": "aa11", "created": 10},
                    "2": {"material": "bb22", "created": 20},
                },
                "min_decryption_version": minimum,
            }
        }
    }


def test_public_context_is_sorted() -> None:
    assert canonical_context({"b": "2", "a": "1"}) == "a=1;b=2"


def test_public_encryption_uses_the_newest_version() -> None:
    token = encrypt(parse_keyring(_keyring()), "app", "hello", {"tenant": "a"})
    assert token.split(":")[1] == "v2"


def test_public_rewrap_moves_to_the_newest_version() -> None:
    keyring = parse_keyring(_keyring())
    token = encrypt(keyring, "app", "hello", {"tenant": "a"})
    rotated = rotate(keyring, "app", "cc33")
    upgraded = rewrap(rotated, "app", token, {"tenant": "a"})
    assert upgraded.split(":")[1] == "v3"


def test_public_rotation_does_not_mutate_the_original() -> None:
    original = parse_keyring(_keyring())
    rotated = rotate(original, "app", "cc33")
    assert "3" in rotated["keys"]["app"]["versions"]
    assert "3" not in original["keys"]["app"]["versions"]
    assert rotated["keys"]["app"]["min_decryption_version"] == 1


def test_public_abort_restores_the_previous_stage() -> None:
    session = new_session()
    keyring = parse_keyring(_keyring())
    assert advance(session, "key-loaded", keyring) is True
    assert advance(session, "encoded", "vault:v2:abc:def:tag") is True
    abort(session, "cancel")
    assert session["stage"] == "key-loaded"
    assert session["token"] is None