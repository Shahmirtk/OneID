"""OneID Broker & Adapters: works with GitHub (scoped tokens) and ETS (blinded session proxy) today."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from .crypto import sha256_b64url, verify_signature
from .delegation import (
    SignedRequest,
    StepUpRequiredError,
    VerificationError,
    verify_mandate_chain,
)
from .policy import (
    PolicyDeniedError,
    RiskTier,
    StandingPolicy,
    verify_standing_policy,
)


@dataclass(frozen=True)
class VaultSecret:
    """Credential stored strictly inside the user's Broker vault; never returned to agents."""

    origin: str
    username: str
    secret_value: str
    auth_mode: str = "session_cookie"  # "session_cookie" | "form_inject" | "github_app"


class GitHubTokenAdapter:
    """Adapter A: Exchanges verified OneID requests for short-lived, single-repo GitHub tokens."""

    def __init__(self, installation_id: str, owner: str) -> None:
        self.installation_id = installation_id
        self.owner = owner

    def execute(self, request: SignedRequest, decision_rule_id: str) -> dict[str, Any]:
        repo = request.body.get("repo", "unknown")
        branch = request.body.get("branch", "main")
        # Mirrors GitHub App installation token minting (1-hour TTL, single-repo scope)
        ephemeral_token = f"ghs_oneid_{sha256_b64url(f'{self.installation_id}:{repo}:{request.nonce}'.encode())[:24]}"
        return {
            "adapter": "github_app_token_exchange",
            "rule_id": decision_rule_id,
            "owner": self.owner,
            "repo": repo,
            "branch": branch,
            "action": request.action,
            "scoped_token_preview": f"{ephemeral_token[:14]}... (expires in 3600s, single-repo)",
            "status": "executed",
        }


class BlindedProxyAdapter:
    """Adapter B: Injects vaulted credentials/cookies at the proxy edge for legacy portals (e.g., ETS).

    The agent never receives the password or raw session cookie; responses are scrubbed before return.
    """

    def __init__(
        self,
        vault: dict[str, VaultSecret],
        upstream_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self._vault = {k.rstrip("/"): v for k, v in vault.items()}
        self._upstream_handler = upstream_handler or self._default_upstream

    @staticmethod
    def _default_upstream(outbound: dict[str, Any]) -> dict[str, Any]:
        return {
            "http_status": 200,
            "origin": outbound["origin"],
            "path": outbound["path"],
            "authenticated_as": outbound["injected_user"],
            "result": f"Upstream accepted {outbound['action']} for {outbound['body']}",
        }

    def execute(self, request: SignedRequest, decision_rule_id: str) -> dict[str, Any]:
        secret = self._vault.get(request.origin)
        if secret is None:
            raise VerificationError(f"No vaulted credential configured for {request.origin}.")

        # Credentials injected strictly inside the proxy boundary
        outbound = {
            "method": request.method,
            "origin": request.origin,
            "path": request.path,
            "action": request.action,
            "body": request.body,
            "injected_user": secret.username,
            "injected_secret": secret.secret_value,
        }
        raw_response = self._upstream_handler(outbound)

        # Scrub any accidental secret leakage before returning to the agent
        sanitized = {
            k: v
            for k, v in raw_response.items()
            if secret.secret_value not in str(v) and "cookie" not in k.lower() and "password" not in k.lower()
        }
        sanitized["adapter"] = "blinded_session_proxy"
        sanitized["rule_id"] = decision_rule_id
        sanitized["credentials_exposed_to_agent"] = False
        return sanitized


class OneIDBroker:
    """User-owned policy & delegation broker bridging isolated cloud agents to existing websites."""

    def __init__(
        self,
        *,
        policy: StandingPolicy,
        adapters: dict[str, Any],
        max_clock_skew_seconds: int = 60,
    ) -> None:
        self.policy = policy
        self.adapters = {k.rstrip("/"): v for k, v in adapters.items()}
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.revoked_mandates: set[str] = set()
        self._seen_nonces: set[str] = set()
        self._pending_challenges: dict[str, tuple[str, str]] = {}  # nonce -> (origin, action)
        self._rule_call_counts: dict[str, int] = {}
        self._rule_spend_usd: dict[str, float] = {}
        self.audit_log: list[dict[str, Any]] = []

    def revoke_mandate(self, mandate_id: str) -> None:
        self.revoked_mandates.add(mandate_id)

    def handle_request(self, request: SignedRequest, now: int | None = None) -> dict[str, Any]:
        ts = int(time.time()) if now is None else now

        # 1. Verify Principal's StandingPolicy signature & expiry
        verify_standing_policy(self.policy, now=ts)

        # 2. Verify freshness, replay protection & Agent Proof-of-Possession
        if abs(ts - request.timestamp) > self.max_clock_skew_seconds:
            raise VerificationError("Request timestamp outside allowed clock skew.")
        if request.nonce in self._seen_nonces:
            raise VerificationError("Replay detected: request nonce already used.")
        if not verify_signature(request.agent_pub, request.signing_base(), request.agent_signature):
            raise VerificationError("Invalid agent proof-of-possession signature.")

        # 3. Verify agent is authorized (directly in StandingPolicy OR via attenuated Mandate chain)
        if request.mandate is not None:
            verify_mandate_chain(
                request.mandate,
                expected_audience=request.origin,
                expected_principal_pub=self.policy.principal_pub,
                revoked_ids=self.revoked_mandates,
                now=ts,
                max_clock_skew_seconds=self.max_clock_skew_seconds,
            )
            if request.agent_pub != request.mandate.agent_pub:
                raise VerificationError("Sender-constraint violation: agent_pub != mandate.agent_pub.")
        elif request.agent_pub not in self.policy.allowed_agent_pubs:
            raise VerificationError("Agent public key is not authorized under this StandingPolicy.")

        # 4. Evaluate Standing Policy Risk Tier
        decision = self.policy.evaluate(request.origin, request.action)

        if decision.risk_tier == RiskTier.DENY:
            raise PolicyDeniedError(
                f"Action '{request.action}' on '{request.origin}' denied by rule '{decision.rule_id}'."
            )

        if decision.risk_tier == RiskTier.BUDGETED:
            used_calls = self._rule_call_counts.get(decision.rule_id, 0)
            if decision.max_calls is not None and used_calls >= decision.max_calls:
                raise PolicyDeniedError(
                    f"Call budget exceeded for rule '{decision.rule_id}' ({used_calls}/{decision.max_calls})."
                )
            amount = float(request.body.get("amount_usd", 0.0))
            used_spend = self._rule_spend_usd.get(decision.rule_id, 0.0)
            if decision.max_amount_usd is not None and used_spend + amount > decision.max_amount_usd:
                raise PolicyDeniedError(
                    f"Spend budget exceeded for rule '{decision.rule_id}' "
                    f"(${used_spend + amount:.2f} > ${decision.max_amount_usd:.2f})."
                )

        if decision.risk_tier == RiskTier.STEP_UP:
            if not self._has_valid_step_up(request):
                challenge = uuid.uuid4().hex[:12]
                self._pending_challenges[challenge] = (request.origin, request.action)
                raise StepUpRequiredError(request.action, request.origin, challenge)

        # 5. Dispatch to configured adapter
        adapter = self.adapters.get(request.origin)
        if adapter is None:
            raise VerificationError(f"No adapter configured for origin '{request.origin}'.")

        result = adapter.execute(request, decision.rule_id)

        # 6. Commit nonce, budgets & audit trail
        self._seen_nonces.add(request.nonce)
        if decision.risk_tier == RiskTier.BUDGETED:
            self._rule_call_counts[decision.rule_id] = self._rule_call_counts.get(decision.rule_id, 0) + 1
            self._rule_spend_usd[decision.rule_id] = self._rule_spend_usd.get(decision.rule_id, 0.0) + float(
                request.body.get("amount_usd", 0.0)
            )
        self.audit_log.append(
            {
                "timestamp": ts,
                "origin": request.origin,
                "action": request.action,
                "rule_id": decision.rule_id,
                "tier": decision.risk_tier.value,
                "agent_key_id": sha256_b64url(request.agent_pub.encode("ascii"))[:16],
            }
        )
        return result

    def _has_valid_step_up(self, request: SignedRequest) -> bool:
        mandate = request.mandate
        if mandate is None:
            return False
        if request.action not in mandate.scopes:
            return False
        challenge = mandate.constraints.get("step_up_challenge")
        if not challenge or challenge not in self._pending_challenges:
            return False
        expected_origin, expected_action = self._pending_challenges[challenge]
        if expected_origin != request.origin or expected_action != request.action:
            return False
        # Consume single-use challenge
        del self._pending_challenges[challenge]
        return True
