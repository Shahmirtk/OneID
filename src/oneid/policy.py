"""Signed Standing Policy engine: eliminates approval fatigue via deterministic risk tiers."""

from __future__ import annotations

import fnmatch
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .crypto import KeyPair, canonical_json, verify_signature
from .delegation import VerificationError


class PolicyDeniedError(VerificationError):
    """Raised when a standing policy denies an action or exhausts a budget."""


class RiskTier(str, Enum):
    AUTONOMOUS = "autonomous"  # Tier 0: zero-prompt autonomous execution
    BUDGETED = "budgeted"      # Tier 1: autonomous within hard call/spend ceiling
    STEP_UP = "step_up"        # Tier 2: requires fresh single-use human step-up
    DENY = "deny"              # Unconditionally blocked


@dataclass(frozen=True)
class PolicyRule:
    """Single deterministic rule evaluated top-to-bottom (first match wins)."""

    rule_id: str
    origin_pattern: str
    action_pattern: str
    risk_tier: RiskTier
    max_calls: int | None = None
    max_amount_usd: float | None = None

    def matches(self, origin: str, action: str) -> bool:
        return fnmatch.fnmatch(origin.rstrip("/"), self.origin_pattern.rstrip("/")) and (
            fnmatch.fnmatch(action, self.action_pattern)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "origin_pattern": self.origin_pattern,
            "action_pattern": self.action_pattern,
            "risk_tier": self.risk_tier.value,
            "max_calls": self.max_calls,
            "max_amount_usd": self.max_amount_usd,
        }


@dataclass(frozen=True)
class PolicyDecision:
    rule_id: str
    risk_tier: RiskTier
    max_calls: int | None = None
    max_amount_usd: float | None = None


@dataclass(frozen=True)
class StandingPolicy:
    """Principal-signed standing policy governing what agents may do autonomously."""

    policy_id: str
    principal_pub: str
    allowed_agent_pubs: tuple[str, ...]
    rules: tuple[PolicyRule, ...]
    issued_at: int
    expires_at: int
    signature: str = ""

    def unsigned_payload(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "principal_pub": self.principal_pub,
            "allowed_agent_pubs": list(self.allowed_agent_pubs),
            "rules": [r.to_dict() for r in self.rules],
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def evaluate(self, origin: str, action: str) -> PolicyDecision:
        """Default-deny rule evaluation: first matching rule determines the risk tier."""
        for rule in self.rules:
            if rule.matches(origin, action):
                return PolicyDecision(
                    rule_id=rule.rule_id,
                    risk_tier=rule.risk_tier,
                    max_calls=rule.max_calls,
                    max_amount_usd=rule.max_amount_usd,
                )
        return PolicyDecision(rule_id="default-deny", risk_tier=RiskTier.DENY)


def sign_standing_policy(
    *,
    principal_keys: KeyPair,
    allowed_agent_pubs: list[str] | tuple[str, ...],
    rules: list[PolicyRule] | tuple[PolicyRule, ...],
    ttl_seconds: int = 30 * 86400,
    now: int | None = None,
) -> StandingPolicy:
    """Human principal signs a long-lived StandingPolicy (e.g., 30 days)."""
    ts = int(time.time()) if now is None else now
    draft = StandingPolicy(
        policy_id=f"pol_{uuid.uuid4().hex[:16]}",
        principal_pub=principal_keys.public_key_b64,
        allowed_agent_pubs=tuple(sorted(set(allowed_agent_pubs))),
        rules=tuple(rules),
        issued_at=ts,
        expires_at=ts + ttl_seconds,
    )
    sig = principal_keys.sign(canonical_json(draft.unsigned_payload()))
    return StandingPolicy(**{**draft.__dict__, "signature": sig})


def verify_standing_policy(policy: StandingPolicy, now: int | None = None) -> None:
    """Verify cryptographic signature and expiry of a StandingPolicy."""
    ts = int(time.time()) if now is None else now
    if ts > policy.expires_at:
        raise VerificationError(f"StandingPolicy {policy.policy_id} has expired.")
    if not verify_signature(
        policy.principal_pub,
        canonical_json(policy.unsigned_payload()),
        policy.signature,
    ):
        raise VerificationError(f"Invalid signature on StandingPolicy {policy.policy_id}.")
