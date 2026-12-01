"""Shamir secret sharing with Feldman commitments and a refresh ceremony.

Shares live in the prime field q = 2305843009213688669.  Commitments are
computed in the order-q subgroup of Z_p* with p = 2*q+1 and generator 4, so the
Feldman check is exact: 4**y == prod(C_j ** (x**j)) mod p.  A dealer derives
its polynomial deterministically from the secret and sharing parameters.
Refresh adds a deterministic zero-constant polynomial, so the same secret is
preserved while the old share values become useless.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_ORDER = 2305843009213688669
_GROUP = 4611686018427377339
_G = 4
_MIN_THRESHOLD = 2
_MAX_SHARES = 255
_SHARE_KEYS = frozenset(("x", "y"))
_SHARE_TEXT = re.compile(r"^share1 x=([1-9][0-9]*) y=(0|[1-9][0-9]*)\Z")


def _hash_int(data):
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % _ORDER


def _coefficients(secret, threshold, count):
    prefix = (
        b"mpc-coeff|"
        + secret.to_bytes(8, "big")
        + threshold.to_bytes(2, "big")
        + count.to_bytes(2, "big")
    )
    values = [secret]
    for index in range(1, threshold):
        values.append(_hash_int(prefix + index.to_bytes(2, "big")))
    return values


def _evaluate(coefficients, x):
    acc = 0
    for coefficient in reversed(coefficients):
        acc = (acc * x + coefficient) % _ORDER
    return acc


def _refresh_coefficient(epoch, index):
    return _hash_int(
        b"mpc-refresh|" + epoch.to_bytes(4, "big") + index.to_bytes(2, "big")
    )


def _check_share(share):
    if not isinstance(share, dict) or frozenset(share) != _SHARE_KEYS:
        raise ValueError("invalid share")
    x = share["x"]
    y = share["y"]
    if type(x) is not int or not (1 <= x <= _MAX_SHARES):
        raise ValueError("invalid share")
    if type(y) is not int or not (0 <= y < _ORDER):
        raise ValueError("invalid share")
    return x, y


def encode_share(share):
    """Render a share as one canonical line."""
    x, y = _check_share(share)
    return "share1 x=%d y=%d" % (x, y)


def decode_share(text):
    """Parse a canonical share line."""
    if not isinstance(text, str):
        raise ValueError("invalid share")
    match = _SHARE_TEXT.match(text)
    if match is None:
        raise ValueError("invalid share")
    share = {"x": int(match.group(1)), "y": int(match.group(2))}
    _check_share(share)
    return share


def verify_share(commitments, share):
    """Check one share against Feldman commitments."""
    x, y = _check_share(share)
    if not isinstance(commitments, (list, tuple)) or not commitments:
        raise ValueError("invalid commitments")
    for commitment in commitments:
        if type(commitment) is not int or not (1 <= commitment < _GROUP):
            raise ValueError("invalid commitments")
    left = pow(_G, y, _GROUP)
    right = 1
    power = 1
    for commitment in commitments:
        right = right * pow(commitment, power, _GROUP) % _GROUP
        power = power * x % _ORDER
    return left == right


def reconstruct(shares, threshold):
    """Interpolate the constant term from at least ``threshold`` shares."""
    if type(threshold) is not int or not (_MIN_THRESHOLD <= threshold <= _MAX_SHARES):
        raise ValueError("invalid threshold")
    if not isinstance(shares, (list, tuple)):
        raise ValueError("invalid shares")
    if len(shares) < threshold:
        raise ValueError("not enough shares")
    seen = set()
    for share in shares:
        x, _y = _check_share(share)
        if x in seen:
            raise ValueError("duplicate share")
        seen.add(x)
    secret = 0
    for index, share in enumerate(shares):
        numerator = 1
        denominator = 1
        for other_index, other in enumerate(shares):
            if index == other_index:
                continue
            numerator = numerator * (0 - other["x"]) % _ORDER
            denominator = denominator * (share["x"] - other["x"]) % _ORDER
        secret = (secret + share["y"] * numerator * pow(denominator, -1, _ORDER)) % _ORDER
    return secret


def refresh_shares(shares, threshold, epoch):
    """Re-randomise share values while keeping the secret unchanged."""
    if type(threshold) is not int or not (_MIN_THRESHOLD <= threshold <= _MAX_SHARES):
        raise ValueError("invalid threshold")
    if type(epoch) is not int or not (0 <= epoch < 2 ** 32):
        raise ValueError("invalid epoch")
    refreshed = []
    for share in shares:
        x, y = _check_share(share)
        mask = 0
        power = x
        for index in range(1, threshold):
            mask = (mask + _refresh_coefficient(epoch, index) * power) % _ORDER
            power = power * x % _ORDER
        refreshed.append({"x": x, "y": (y + mask) % _ORDER})
    return refreshed


def open_ceremony(secret, threshold, count):
    """Stage 1: validate the ceremony parameters."""
    if type(secret) is not int or not (0 <= secret < _ORDER):
        raise ValueError("invalid secret")
    if type(threshold) is not int or not (_MIN_THRESHOLD <= threshold <= _MAX_SHARES):
        raise ValueError("invalid threshold")
    if type(count) is not int or not (threshold <= count <= _MAX_SHARES):
        raise ValueError("invalid count")
    return {
        "phase": "planned",
        "secret": secret,
        "threshold": threshold,
        "count": count,
        "shares": [],
        "commitments": [],
        "recovered": None,
    }


def deal_ceremony(state):
    """Stage 2: deal shares and publish commitments."""
    if state.get("phase") != "planned":
        raise ValueError("bad phase")
    coefficients = _coefficients(state["secret"], state["threshold"], state["count"])
    commitments = [pow(_G, coefficient, _GROUP) for coefficient in coefficients]
    shares = [
        {"x": x, "y": _evaluate(coefficients, x)}
        for x in range(1, state["count"] + 1)
    ]
    dealt = dict(state)
    dealt["shares"] = shares
    dealt["commitments"] = commitments
    dealt["phase"] = "dealt"
    return dealt


def verify_ceremony(state):
    """Stage 3: check every dealt share against the commitments."""
    if state.get("phase") != "dealt":
        raise ValueError("bad phase")
    shares = state["shares"]
    if len(shares) != state["count"]:
        raise ValueError("share verification failed")
    for share in shares:
        if not verify_share(state["commitments"], share):
            raise ValueError("share verification failed")
    if state["commitments"][0] != pow(_G, state["secret"], _GROUP):
        raise ValueError("share verification failed")
    verified = dict(state)
    verified["phase"] = "verified"
    return verified


def close_ceremony(state):
    """Stage 4: reconstruct the secret from a qualifying subset."""
    if state.get("phase") != "verified":
        raise ValueError("bad phase")
    subset = state["shares"][: state["threshold"]]
    recovered = reconstruct(subset, state["threshold"])
    if recovered != state["secret"]:
        raise ValueError("reconstruction mismatch")
    closed = dict(state)
    closed["recovered"] = recovered
    closed["phase"] = "closed"
    return closed