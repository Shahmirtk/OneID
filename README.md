# OneID

> **Standing-policy cryptographic identity & delegation for the agentic web — built to work with today's internet.**

OneID lets an AI agent running anywhere (including an isolated cloud sandbox triggered from your phone) act on your behalf across **modern APIs (GitHub)** and **legacy password-only portals (ETS)** without handing the agent your passwords, cookies, or god-mode API keys — and without forcing you to tap "Approve" on every little action.

## How OneID Solves Both Problems

1. **No Approval Fatigue (Standing Policies + Risk Cliffs):**
   You sign a single **Standing Policy** with your hardware key / Passkey that classifies actions into deterministic tiers enforced in code, never by the LLM:
   - **Tier 0 (`AUTONOMOUS`):** Routine actions run silently (e.g., reading repos, pushing to feature branches, checking GRE slots, staging bookings).
   - **Tier 1 (`BUDGETED`):** Autonomous up to a hard spend or rate ceiling (e.g., max 10 writes/hour or `$25/day`).
   - **Tier 2 (`STEP_UP`):** Hard-blocked until you tap Approve on your phone with a single-use signed challenge (e.g., paying `$249` on ETS, merging to `main`, changing account email/2FA).
   - **`DENY`:** Unconditionally blocked (e.g., deleting repositories, exporting credentials).

2. **Works on Today's Internet (Zero Site Overhaul Required):**
   The **OneID Broker** sits between your agent and the web using pluggable adapters:
   - **GitHub / OAuth Adapter:** Verifies your agent's signed request against your Standing Policy and mints a short-lived, single-repo scoped token on the fly.
   - **Blinded Session Proxy Adapter (ETS & Legacy Portals):** Injects your vaulted credentials or session cookie at the proxy boundary so the agent operates post-login **without ever seeing your password**, while hard-blocking Tier 2 URLs/actions.
   - **Native Origin Verifier (Opt-In):** Standard dual-signature verification (Principal Mandate + RFC 9421 Agent Proof-of-Possession) for APIs and MCP servers that adopt OneID natively.

## Repository Structure

```text
OneID/
├── README.md
├── LICENSE
├── pyproject.toml
├── docs/
│   └── ARCHITECTURE.md          # Full protocol spec, threat model & roadmap
├── src/
│   └── oneid/
│       ├── __init__.py
│       ├── crypto.py            # Ed25519 keys, canonical JSON & digests
│       ├── policy.py            # Signed Standing Policy engine & risk tiers
│       ├── delegation.py        # Dual-signed Mandates, attenuation & native verifier
│       └── broker.py            # OneID Broker, GitHub Adapter & Blinded Proxy Adapter
├── examples/
│   └── demo_github_and_ets.py   # Runnable end-to-end GitHub + ETS GRE demo
└── tests/
    └── test_oneid.py            # Adversarial & functional test suite
```

## Quick Start

Requires Python 3.10+ and `cryptography`.

```bash
# Run the end-to-end GitHub + ETS GRE demo
PYTHONPATH=src python3 examples/demo_github_and_ets.py

# Run the full test suite
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
