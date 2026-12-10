"""Dual-signed Mandates, monotonic sub-delegation, RFC-9421-style request signing & verifier."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .crypto import KeyPair, canonical_json, sha256_b64url, verify_signature


class OneIDError(Exception):
    """Base exception for OneID protocol errors."""


class VerificationError(OneIDError):
    """Raised when cryptographic, scope, origin, replay, or policy verification fails."""


class StepUpRequiredError(VerificationError):
    """Raised when an action crosses a Tier 2 cliff and requires fresh human approval."""

    def __init__(self, action: str, origin: str, challenge_nonce: str) -> None:
        self.action = action
        self.origin = origin
        self.challenge_nonce = challenge_nonce
        super().__init__(
            f"401 OneID-Step-Up required for '{action}' on '{origin}' (challenge={challenge_nonce})"
        )


@dataclass(frozen=True)
class MandateToken:
    """Signed delegation token from a Principal (root) or parent Agent (attenuated)."""

    mandate_id: str
    principal_pub: str
    issuer_pub: str
    agent_pub: str
    audience: str
    scopes: tuple[str, ...]
    issued_at: int
    expires_at: int
    constraints: dict[str, Any] = field(default_factory=dict)
    parent_mandate: "MandateToken | None" = None
    signature: str = ""

    def unsigned_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mandate_id": self.mandate_id,
            "principal_pub": self.principal_pub,
            "issuer_pub": self.issuer_pub,
            "agent_pub": self.agent_pub,
            "audience": self.audience,
            "scopes": list(self.scopes),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "constraints": self.constraints,
        }
        if self.parent_mandate is not None:
            payload["parent_mandate_hash"] = self.parent_mandate.token_hash()
        return payload

    def token_hash(self) -> str:
        full = self.unsigned_payload()
        full["signature"] = self.signature
        return sha256_b64url(canonical_json(full))


@dataclass(frozen=True)
class SignedRequest:
    """Agent-signed request proving possession of agent_priv (RFC 9421 style)."""

    method: str
    origin: str
    path: str
    action: str
    agent_pub: str
    body: dict[str, Any]
    timestamp: int
    nonce: str
    mandate: MandateToken | None = None
    agent_signature: str = ""

    def signing_base(self) -> bytes:
        return canonical_json(
            {
                "method": self.method.upper(),
                "origin": self.origin,
                "path": self.path,
                "action": self.action,
                "agent_pub": self.agent_pub,
                "body_digest": sha256_b64url(canonical_json(self.body)),
                "timestamp": self.timestamp,
                "nonce": self.nonce,
                "mandate_hash": self.mandate.token_hash() if self.mandate else None,
            }
        )


def mint_mandate(
    *,
    principal_keys: KeyPair,
    agent_pub: str,
    audience: str,
    scopes: list[str] | tuple[str, ...],
    ttl_seconds: int = 300,
    constraints: dict[str, Any] | None = None,
    now: int | None = None,
) -> MandateToken:
    ts = int(time.time()) if now is None else now
    draft = MandateToken(
        mandate_id=f"mnd_{uuid.uuid4().hex[:16]}",
        principal_pub=principal_keys.public_key_b64,
        issuer_pub=principal_keys.public_key_b64,
        agent_pub=agent_pub,
        audience=audience.rstrip("/"),
        scopes=tuple(sorted(set(scopes))),
        issued_at=ts,
        expires_at=ts + ttl_seconds,
        constraints=dict(constraints or {}),
        parent_mandate=None,
    )
    sig = principal_keys.sign(canonical_json(draft.unsigned_payload()))
    return MandateToken(**{**draft.__dict__, "signature": sig})


def attenuate_mandate(
    *,
    parent_mandate: MandateToken,
    parent_agent_keys: KeyPair,
    sub_agent_pub: str,
    narrowed_scopes: list[str] | tuple[str, ...],
    ttl_seconds: int,
    extra_constraints: dict[str, Any] | None = None,
    now: int | None = None,
) -> MandateToken:
    ts = int(time.time()) if now is None else now
    if parent_agent_keys.public_key_b64 != parent_mandate.agent_pub:
        raise VerificationError("Only the delegated agent may attenuate its mandate.")

    requested_scopes = tuple(sorted(set(narrowed_scopes)))
    if not set(requested_scopes).issubset(set(parent_mandate.scopes)):
        raise VerificationError("Sub-delegation cannot widen scopes beyond parent mandate.")

    child_exp = min(ts + ttl_seconds, parent_mandate.expires_at)
    merged_constraints = dict(parent_mandate.constraints)
    if extra_constraints:
        merged_constraints.update(extra_constraints)

    draft = MandateToken(
        mandate_id=f"mnd_{uuid.uuid4().hex[:16]}",
        principal_pub=parent_mandate.principal_pub,
        issuer_pub=parent_agent_keys.public_key_b64,
        agent_pub=sub_agent_pub,
        audience=parent_mandate.audience,
        scopes=requested_scopes,
        issued_at=ts,
        expires_at=child_exp,
        constraints=merged_constraints,
        parent_mandate=parent_mandate,
    )
    sig = parent_agent_keys.sign(canonical_json(draft.unsigned_payload()))
    return MandateToken(**{**draft.__dict__, "signature": sig})


def sign_request(
    *,
    agent_keys: KeyPair,
    method: str,
    origin: str,
    path: str,
    action: str,
    body: dict[str, Any] | None = None,
    mandate: MandateToken | None = None,
    now: int | None = None,
    nonce: str | None = None,
) -> SignedRequest:
    ts = int(time.time()) if now is None else now
    req_nonce = nonce or uuid.uuid4().hex
    draft = SignedRequest(
        method=method.upper(),
        origin=origin.rstrip("/"),
        path=path,
        action=action,
        agent_pub=agent_keys.public_key_b64,
        body=dict(body or {}),
        timestamp=ts,
        nonce=req_nonce,
        mandate=mandate,
    )
    sig = agent_keys.sign(draft.signing_base())
    return SignedRequest(**{**draft.__dict__, "agent_signature": sig})


def verify_mandate_chain(
    mandate: MandateToken,
    *,
    expected_audience: str,
    expected_principal_pub: str | None,
    revoked_ids: set[str],
    now: int,
    max_clock_skew_seconds: int = 60,
) -> None:
    if mandate.mandate_id in revoked_ids:
        raise VerificationError(f"Mandate {mandate.mandate_id} has been revoked.")
    if mandate.audience != expected_audience.rstrip("/"):
        raise VerificationError(
            f"Audience mismatch: mandate for '{mandate.audience}', expected '{expected_audience}'."
        )
    if now > mandate.expires_at:
        raise VerificationError(f"Mandate {mandate.mandate_id} has expired.")
    if now + max_clock_skew_seconds < mandate.issued_at:
        raise VerificationError("Mandate issued_at is in the future.")
    if not verify_signature(
        mandate.issuer_pub,
        canonical_json(mandate.unsigned_payload()),
        mandate.signature,
    ):
        raise VerificationError(f"Invalid signature on mandate {mandate.mandate_id}.")

    if mandate.parent_mandate is None:
        if mandate.issuer_pub != mandate.principal_pub:
            raise VerificationError("Root mandate issuer must match principal_pub.")
        if expected_principal_pub and mandate.principal_pub != expected_principal_pub:
            raise VerificationError("Mandate principal does not match expected principal.")
    else:
        parent = mandate.parent_mandate
        if mandate.issuer_pub != parent.agent_pub:
            raise VerificationError("Broken delegation chain: issuer != parent.agent_pub.")
        if mandate.principal_pub != parent.principal_pub:
            raise VerificationError("Broken delegation chain: principal mismatch.")
        if not set(mandate.scopes).issubset(set(parent.scopes)):
            raise VerificationError("Monotonic attenuation violated: child widened scopes.")
        if mandate.expires_at > parent.expires_at:
            raise VerificationError("Monotonic attenuation violated: child extended expiry.")
        verify_mandate_chain(
            parent,
            expected_audience=expected_audience,
            expected_principal_pub=expected_principal_pub,
            revoked_ids=revoked_ids,
            now=now,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )


class OriginVerifier:
    """Native OneID verifier for sites/APIs that accept dual-signed Mandates directly."""

    def __init__(
        self,
        *,
        origin: str,
        step_up_actions: set[str] | None = None,
        max_clock_skew_seconds: int = 60,
    ) -> None:
        self.origin = origin.rstrip("/")
        self.step_up_actions = set(step_up_actions or set())
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.registered_principals: dict[str, str] = {}
        self.revoked_mandates: set[str] = set()
        self._seen_nonces: set[str] = set()

    def register_principal(self, account_id: str, principal_pub: str) -> None:
        self.registered_principals[principal_pub] = account_id

    def revoke(self, mandate_id: str) -> None:
        self.revoked_mandates.add(mandate_id)

    def verify_request(self, request: SignedRequest, now: int | None = None) -> dict[str, Any]:
        ts = int(time.time()) if now is None else now
        if request.mandate is None:
            raise VerificationError("Native OriginVerifier requires a MandateToken.")
        if request.origin != self.origin:
            raise VerificationError("Request origin does not match verifier origin.")
        if abs(ts - request.timestamp) > self.max_clock_skew_seconds:
            raise VerificationError("Request timestamp outside allowed clock skew.")
        if request.nonce in self._seen_nonces:
            raise VerificationError("Replay detected: request nonce already used.")

        if request.mandate.principal_pub not in self.registered_principals:
            raise VerificationError("Unregistered principal public key.")

        verify_mandate_chain(
            request.mandate,
            expected_audience=self.origin,
            expected_principal_pub=request.mandate.principal_pub,
            revoked_ids=self.revoked_mandates,
            now=ts,
            max_clock_skew_seconds=self.max_clock_skew_seconds,
        )

        if request.agent_pub != request.mandate.agent_pub:
            raise VerificationError("Sender-constraint violation: request agent_pub != mandate.agent_pub.")
        if not verify_signature(request.mandate.agent_pub, request.signing_base(), request.agent_signature):
            raise VerificationError("Invalid agent proof-of-possession signature.")

        if request.action in self.step_up_actions and not request.mandate.constraints.get("step_up_approved"):
            raise StepUpRequiredError(request.action, self.origin, uuid.uuid4().hex[:12])

        if request.action not in request.mandate.scopes:
            raise VerificationError(f"Action '{request.action}' not permitted by mandate scopes.")

        self._seen_nonces.add(request.nonce)
        return {
            "account_id": self.registered_principals[request.mandate.principal_pub],
            "mandate_id": request.mandate.mandate_id,
            "action": request.action,
            "verified": True,
        }
