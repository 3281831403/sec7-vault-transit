"""Regression tests for tickets 7731: rotation, AAD, rollback and abort."""

from __future__ import annotations

import pytest

from vtransit import (
    abort,
    advance,
    canonical_context,
    decrypt,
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


# --- rotation uses the new key immediately ------------------------------------


def test_rotation_encrypts_with_the_new_version() -> None:
    keyring = parse_keyring(_keyring())
    rotated = rotate(keyring, "app", "cc33")
    token = encrypt(rotated, "app", "hello")
    assert token.split(":")[1] == "v3"


def test_rotation_keeps_the_decryption_floor() -> None:
    rotated = rotate(parse_keyring(_keyring()), "app", "cc33")
    assert rotated["keys"]["app"]["min_decryption_version"] == 1


def test_rotation_does_not_mutate_the_input() -> None:
    keyring = parse_keyring(_keyring())
    rotate(keyring, "app", "cc33")
    assert sorted(keyring["keys"]["app"]["versions"]) == ["1", "2"]


def test_rotation_rejects_empty_material() -> None:
    assert rotate(parse_keyring(_keyring()), "app", "") is None


# --- AAD binding --------------------------------------------------------------


def test_context_key_order_is_irrelevant_to_the_token() -> None:
    keyring = parse_keyring(_keyring())
    first = encrypt(keyring, "app", "hello", {"a": "1", "b": "2"})
    second = encrypt(keyring, "app", "hello", {"b": "2", "a": "1"})
    assert first == second
    assert decrypt(keyring, "app", first, {"b": "2", "a": "1"}) == "hello"


def test_any_context_change_fails_decryption() -> None:
    keyring = parse_keyring(_keyring())
    token = encrypt(keyring, "app", "hello", {"a": "1", "b": "2"})
    assert decrypt(keyring, "app", token, {"a": "1", "b": "3"}) is None
    assert decrypt(keyring, "app", token, {"a": "1"}) is None
    assert decrypt(keyring, "app", token, {"a": "1", "c": "2"}) is None
    assert decrypt(keyring, "app", token, None) is None


def test_context_encoding_rules() -> None:
    assert canonical_context({}) == ""
    assert canonical_context(None) == ""
    assert canonical_context({"b": "2", "a": "1"}) == "a=1;b=2"
    assert canonical_context({"a": "1;2"}) is None
    assert canonical_context({"a=b": "1"}) is None
    assert canonical_context({"": "1"}) is None
    assert canonical_context({"a": "x" * 255}) is None
    assert canonical_context({"a": "x" * 254}) is not None


# --- rollback: old ciphertext stays readable ----------------------------------


def test_old_ciphertext_still_decrypts_after_rotation() -> None:
    keyring = parse_keyring(_keyring())
    token = encrypt(keyring, "app", "hello", {"tenant": "a"})
    rotated = rotate(keyring, "app", "cc33")
    assert decrypt(rotated, "app", token, {"tenant": "a"}) == "hello"


def test_decryption_respects_the_floor() -> None:
    token = encrypt(parse_keyring(_keyring()), "app", "hello")
    raised = parse_keyring(_keyring(minimum=3))
    assert decrypt(raised, "app", token) is None


def test_decryption_rejects_unknown_versions() -> None:
    keyring = parse_keyring(_keyring())
    token = encrypt(keyring, "app", "hello")
    assert decrypt(keyring, "app", token.replace("vault:v2", "vault:v7")) is None


def test_token_tampering_is_rejected() -> None:
    keyring = parse_keyring(_keyring())
    token = encrypt(keyring, "app", "hello", {"tenant": "a"})
    head, rest = token.rsplit(":", 1)
    flipped = head + ":" + ("0" if rest[-1] != "0" else "1")
    assert decrypt(keyring, "app", flipped, {"tenant": "a"}) is None


# --- rewrap -------------------------------------------------------------------


def test_rewrap_moves_to_latest_and_preserves_plaintext() -> None:
    keyring = parse_keyring(_keyring())
    token = encrypt(keyring, "app", "hello", {"tenant": "a"})
    rotated = rotate(keyring, "app", "cc33")
    upgraded = rewrap(rotated, "app", token, {"tenant": "a"})
    assert upgraded.split(":")[1] == "v3"
    assert decrypt(rotated, "app", upgraded, {"tenant": "a"}) == "hello"


def test_rewrap_is_stable_for_the_same_version() -> None:
    keyring = parse_keyring(_keyring())
    token = encrypt(keyring, "app", "hello", {"tenant": "a"})
    assert rewrap(keyring, "app", token, {"tenant": "a"}) == token


def test_rewrap_rejects_a_wrong_context() -> None:
    keyring = parse_keyring(_keyring())
    token = encrypt(keyring, "app", "hello", {"tenant": "a"})
    assert rewrap(keyring, "app", token, {"tenant": "b"}) is None


# --- determinism --------------------------------------------------------------


def test_encryption_is_deterministic() -> None:
    keyring = parse_keyring(_keyring())
    assert encrypt(keyring, "app", "hello", {"a": "1"}) == encrypt(keyring, "app", "hello", {"a": "1"})


# --- keyring validation -------------------------------------------------------


def test_parse_keyring_normalizes_version_order() -> None:
    raw = {"keys": {"app": {"versions": {
        "10": {"material": "x", "created": 3},
        "2": {"material": "y", "created": 1},
    }, "min_decryption_version": 1}}}
    parsed = parse_keyring(raw)
    assert list(parsed["keys"]["app"]["versions"]) == ["2", "10"]


@pytest.mark.parametrize(
    "raw",
    [
        {"keys": {"app": {"versions": {}, "min_decryption_version": 1}}},
        {"keys": {"app": {"versions": {"1": {"material": ""}}, "min_decryption_version": 1}}},
        {"keys": {"app": {"versions": {"0": {"material": "x"}}, "min_decryption_version": 1}}},
        {"keys": {"app": {"versions": {"1": {"material": "x"}}, "min_decryption_version": 0}}},
        {"keys": {"app": {"versions": {"1": {"material": "x"}}, "min_decryption_version": 2}}},
        {"keys": {"app": {"versions": {"1": {"material": "x", "created": 1.5}}, "min_decryption_version": 1}}},
        {"keys": {"app": {"versions": {"1": {"material": "x", "created": True}}, "min_decryption_version": 1}}},
        {"keys": {"app": {"versions": {"x": {"material": "x"}}, "min_decryption_version": 1}}},
        {"keys": {}},
        {},
    ],
)
def test_parse_keyring_rejects_invalid_documents(raw) -> None:
    assert parse_keyring(raw) is None


# --- pipeline checkpoints -----------------------------------------------------


def _loaded_session():
    session = new_session()
    assert advance(session, "key-loaded", parse_keyring(_keyring())) is True
    assert advance(session, "encoded", "vault:v2:abc:def:tag") is True
    assert advance(session, "sealed", "seal-blob") is True
    return session


def test_stages_must_advance_one_step() -> None:
    session = new_session()
    assert advance(session, "encoded", "token") is False
    assert session["stage"] == "pending"
    loaded = _loaded_session()
    assert advance(loaded, "committed", {"ok": True}) is True
    assert advance(loaded, "committed", {"ok": True}) is False
    assert advance(loaded, "sealed", "again") is False


def test_abort_restores_the_previous_checkpoint() -> None:
    session = _loaded_session()
    assert advance(session, "committed", {"ok": True}) is True
    abort(session, "cancel")
    assert session["stage"] == "sealed"
    assert session["result"] is None
    assert session["token"] == "vault:v2:abc:def:tag"
    assert session["keyring"] is not None
    abort(session, "cancel")
    assert session["stage"] == "encoded"
    assert session["seal"] is None
    assert session["token"] == "vault:v2:abc:def:tag"
    abort(session, "cancel")
    assert session["stage"] == "key-loaded"
    assert session["keyring"] is not None
    abort(session, "cancel")
    assert session["stage"] == "pending"
    assert session["keyring"] is None
