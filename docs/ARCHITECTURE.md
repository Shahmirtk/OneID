# OneID Architecture & Protocol Specification (v0.1 Draft)

## 1. Design Goals

1. **Zero Passwords Exposed to Agents:** Agents never receive raw user passwords, master Personal Access Tokens, or unrestricted browser cookies.
2. **Zero Approval Fatigue:** Routine operations execute autonomously under a Principal-signed **Standing Policy**; humans are only interrupted at explicit, irreversible **Step-Up Cliffs**.
3. **Day-1 Compatibility:** Works immediately with existing services via **Broker Adapters** (GitHub App token exchange for modern APIs; Blinded Session Proxy for legacy password-only portals like ETS) while providing a clean native verification path for sites that opt in.
4. **Adversarial Resilience:** Prompt injection, stolen tokens, replay attacks, and rogue sub-agents are blocked cryptographically and deterministically outside the LLM.

## 2. Trust Architecture

```mermaid
sequenceDiagram
    participant H as "Human Principal (Phone / Passkey)"
    participant B as "OneID Broker (User-Controlled Vault + Policy Engine)"
    participant A as "AI Agent (Isolated Cloud Sandbox)"
    participant S as "Target Site (GitHub / ETS)"

    H->>B: "1. Sign Standing Policy (Tier 0/1/2 Rules + Agent PubKey)"
    A->>B: "2. Signed Action Request (Agent PrivKey PoP + Nonce)"
    B->>B: "3. Verify Policy Sig + Agent PoP + Evaluate Tier/Budget"
    alt "Tier 0/1: Autonomous & Within Budget"
        B->>S: "4a. Execute via Scoped Token (GitHub) or Blinded Session (ETS)"
        S-->>B: "Response"
        B-->>A: "Sanitized Result (No Credentials Leaked)"
    else "Tier 2: Step-Up Cliff (e.g., Payment / Delete)"
        B-->>A: "401 Step-Up Challenge (Nonce)"
        A->>H: "Request One-Tap Biometric Step-Up"
        H-->>A: "Single-Use Signed Step-Up Mandate"
        A->>B: "Retry with Step-Up Mandate"
        B->>S: "Execute Approved Action"
    end
```

## 3. Core Components

### 3.1 Signed Standing Policy (`oneid.policy`)
A `StandingPolicy` is signed by the Human Principal's asymmetric key (`principal_pub`) and binds:
- `policy_id`, `principal_pub`, `allowed_agent_pubs`, `issued_at`, `expires_at`
- Ordered `PolicyRule` entries matching `origin_pattern`, `action_pattern`, and `risk_tier` (`AUTONOMOUS`, `BUDGETED`, `STEP_UP`, `DENY`)
- Optional `max_calls` (rate ceiling) and `max_amount_usd` (spend ceiling) for `BUDGETED` rules.

Evaluation is **default-deny**: if no rule matches, the Broker rejects the request.

### 3.2 Dual-Signed Delegation (`oneid.delegation`)
- **MandateToken:** Signed by the Principal (root) or by a delegated parent agent (monotonic attenuation). Carries `agent_pub` (sender-constrained), `audience`, `scopes`, `constraints`, and `expires_at`.
- **SignedRequest:** Signed by the active agent's private key over method, origin, path, action, body SHA-256 digest, timestamp, nonce, and optional mandate hash (aligned with RFC 9421 HTTP Message Signatures).
- **Monotonic Attenuation:** Sub-agents can only receive a subset of parent scopes and an equal or earlier expiry.

### 3.3 OneID Broker & Adapters (`oneid.broker`)
- **`OneIDBroker`:** Verifies policy signatures, enforces clock-skew and single-use nonces, tracks deterministic rate/spend budgets, and enforces Step-Up challenges.
- **`GitHubTokenAdapter`:** Exchanges an approved agent request for a short-lived, single-repo scoped token (matching GitHub App installation token semantics) without exposing user credentials.
- **`BlindedProxyAdapter`:** Injects vaulted credentials/cookies at the proxy edge for legacy portals (`ereg.ets.org`), redacts sensitive headers/secrets before returning output to the agent, and enforces Tier 2 cliffs before any irreversible POST reaches the portal.

## 4. Implementation Roadmap

1. **v0.1 (Current):** Core Ed25519 crypto, Signed Standing Policy Engine, Dual-Signed Mandates, Broker with GitHub & Blinded ETS Adapters, adversarial test suite.
2. **v0.2 (Live GitHub Test):** Wire `GitHubTokenAdapter` to a real GitHub App private key so an isolated agent can push to `Shahmirtk/OneID` using a OneID Standing Policy end-to-end.
3. **v0.3 (Passkey Signer + Local Daemon):** Add WebAuthn/Passkey signing UI (phone/browser) for approving Standing Policies and Tier 2 Step-Up challenges.
4. **v0.4 (Live Blinded Proxy + RFC 9421 Middleware):** Build an HTTP/Playwright blinded proxy for legacy portals and a drop-in FastAPI/Cloudflare Worker verifier for native OneID sites.
