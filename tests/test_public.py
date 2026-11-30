"""Public contract tests for the Shamir / Feldman sharing ceremony."""

from __future__ import annotations

import pytest

from mpcshare import (
    close_ceremony,
    deal_ceremony,
    decode_share,
    encode_share,
    open_ceremony,
    reconstruct,
    refresh_shares,
    verify_ceremony,
    verify_share,
)

SECRET = 1234567890123456789
COMMITMENT_ZERO = 3715551392808720830
SHARES = [
    {"x": 1, "y": 519085080231910178},
    {"x": 2, "y": 1579018028375226926},
    {"x": 3, "y": 2108523725339718364},
    {"x": 4, "y": 2107602171125384492},
    {"x": 5, "y": 1576253365732225310},
]


def _dealt():
    return deal_ceremony(open_ceremony(SECRET, 3, 5))


def test_public_dealt_shares_and_commitments() -> None:
    state = _dealt()
    assert state["phase"] == "dealt"
    assert state["commitments"][0] == COMMITMENT_ZERO
    assert state["shares"] == SHARES
    assert all(verify_share(state["commitments"], share) for share in SHARES)
    tampered = dict(SHARES[1])
    tampered["y"] += 1
    assert verify_share(state["commitments"], tampered) is False


def test_public_reconstruct_any_qualifying_subset() -> None:
    assert reconstruct(SHARES[:3], 3) == SECRET
    assert reconstruct([SHARES[0], SHARES[2], SHARES[4]], 3) == SECRET
    with pytest.raises(ValueError):
        reconstruct(SHARES[:2], 3)
    with pytest.raises(ValueError) as excinfo:
        reconstruct([SHARES[0], SHARES[0], SHARES[1]], 3)
    assert str(excinfo.value) == "duplicate share"


def test_public_refresh_preserves_secret() -> None:
    refreshed = refresh_shares(SHARES, 3, 7)
    assert refreshed != SHARES
    assert reconstruct(refreshed[:3], 3) == SECRET
    again = refresh_shares(SHARES, 3, 8)
    assert again != refreshed
    assert reconstruct(again[:3], 3) == SECRET
    assert refresh_shares(SHARES, 3, 7) == refreshed


def test_public_share_text_is_canonical() -> None:
    text = "share1 x=2 y=1579018028375226926"
    assert encode_share(SHARES[1]) == text
    assert decode_share(text) == SHARES[1]
    for bad in (
        "share1 x=02 y=1579018028375226926",
        "share1 x=2 y=01579018028375226926",
        "share1 x=2 y=0x16e4",
        "share1 x=2 y=1579018028375226926 ",
        "share1 x=0 y=1",
        "share1 x=2",
    ):
        with pytest.raises(ValueError):
            decode_share(bad)


def test_public_ceremony_stages_are_ordered() -> None:
    state = open_ceremony(SECRET, 3, 5)
    assert state["phase"] == "planned"
    with pytest.raises(ValueError):
        verify_ceremony(state)
    state = deal_ceremony(state)
    with pytest.raises(ValueError):
        close_ceremony(state)
    broken = dict(state)
    broken["shares"] = [dict(SHARES[0]), dict(SHARES[1])]
    with pytest.raises(ValueError):
        verify_ceremony(broken)
    assert state["phase"] == "dealt"
    state = verify_ceremony(state)
    assert state["phase"] == "verified"
    closed = close_ceremony(state)
    assert closed["phase"] == "closed"
    assert closed["recovered"] == SECRET
    with pytest.raises(ValueError):
        close_ceremony(closed)