"""End-to-end OneID demo: GitHub (zero-prompt autonomy) + ETS GRE (blinded login + payment cliff)."""

from oneid import (
    BlindedProxyAdapter,
    GitHubTokenAdapter,
    KeyPair,
    OneIDBroker,
    PolicyDeniedError,
    PolicyRule,
    RiskTier,
    StepUpRequiredError,
    VaultSecret,
    mint_mandate,
    sign_request,
    sign_standing_policy,
)


def main() -> None:
    print("=== OneID Standing-Policy Broker Demo (GitHub + ETS) ===\n")

    # 1. Generate hardware principal key (phone) & isolated cloud agent key
    principal_keys = KeyPair.generate()
    cloud_agent_keys = KeyPair.generate()

    # 2. Human signs ONE 30-day Standing Policy (no per-action approval fatigue)
    policy = sign_standing_policy(
        principal_keys=principal_keys,
        allowed_agent_pubs=[cloud_agent_keys.public_key_b64],
        rules=[
            # GitHub rules
            PolicyRule("gh-read-push", "https://github.com", "git:push:feature", RiskTier.AUTONOMOUS),
            PolicyRule("gh-main-merge", "https://github.com", "git:push:main", RiskTier.STEP_UP),
            PolicyRule("gh-no-delete", "https://github.com", "repo:delete", RiskTier.DENY),
            # ETS GRE rules
            PolicyRule("ets-search-stage", "https://ereg.ets.org", "gre:booking:*", RiskTier.AUTONOMOUS),
            PolicyRule("ets-pay-cliff", "https://ereg.ets.org", "gre:payment:submit", RiskTier.STEP_UP),
        ],
    )

    # 3. Configure user-owned Broker with adapters for existing sites
    broker = OneIDBroker(
        policy=policy,
        adapters={
            "https://github.com": GitHubTokenAdapter(installation_id="inst_9042", owner="Shahmirtk"),
            "https://ereg.ets.org": BlindedProxyAdapter(
                vault={
                    "https://ereg.ets.org": VaultSecret(
                        origin="https://ereg.ets.org",
                        username="shahmirtk",
                        secret_value="SUPER_SECRET_ETS_PASSWORD_NEVER_SEEN_BY_AGENT",
                    )
                }
            ),
        },
    )

    # --- DEMO 1: GitHub ---
    print("[Demo 1] GitHub: Agent pushes feature branch autonomously (Tier 0, zero prompts)")
    gh_push = sign_request(
        agent_keys=cloud_agent_keys,
        method="POST",
        origin="https://github.com",
        path="/Shahmirtk/OneID/git/push",
        action="git:push:feature",
        body={"repo": "OneID", "branch": "feat/standing-policy"},
    )
    print("  Result:", broker.handle_request(gh_push))

    print("\n[Demo 1b] GitHub: Prompt injection attempts repo deletion (DENY)")
    gh_delete = sign_request(
        agent_keys=cloud_agent_keys,
        method="DELETE",
        origin="https://github.com",
        path="/Shahmirtk/OneID",
        action="repo:delete",
        body={"repo": "OneID"},
    )
    try:
        broker.handle_request(gh_delete)
    except PolicyDeniedError as exc:
        print("  Blocked:", exc)

    # --- DEMO 2: ETS GRE ---
    print("\n[Demo 2] ETS GRE: Agent stages booking via Blinded Proxy (Tier 0, zero password exposure)")
    ets_stage = sign_request(
        agent_keys=cloud_agent_keys,
        method="POST",
        origin="https://ereg.ets.org",
        path="/appointments/stage",
        action="gre:booking:stage",
        body={"center": "RTAS Bahria Town Rawalpindi", "after_date": "2026-12-17"},
    )
    stage_res = broker.handle_request(ets_stage)
    print("  Result:", stage_res)

    print("\n[Demo 2b] ETS GRE: Agent hits payment cliff ($249) -> Tier 2 Step-Up Challenge")
    ets_pay = sign_request(
        agent_keys=cloud_agent_keys,
        method="POST",
        origin="https://ereg.ets.org",
        path="/payments/submit",
        action="gre:payment:submit",
        body={"amount_usd": 249.00},
    )
    challenge_nonce = ""
    try:
        broker.handle_request(ets_pay)
    except StepUpRequiredError as exc:
        challenge_nonce = exc.challenge_nonce
        print("  Paused at Cliff:", exc)

    print("\n[Demo 2c] Human taps Passkey on phone for single-use Step-Up -> Payment succeeds")
    step_up_mandate = mint_mandate(
        principal_keys=principal_keys,
        agent_pub=cloud_agent_keys.public_key_b64,
        audience="https://ereg.ets.org",
        scopes=["gre:payment:submit"],
        ttl_seconds=120,
        constraints={"step_up_challenge": challenge_nonce, "exact_amount_usd": 249.00},
    )
    ets_pay_approved = sign_request(
        agent_keys=cloud_agent_keys,
        method="POST",
        origin="https://ereg.ets.org",
        path="/payments/submit",
        action="gre:payment:submit",
        body={"amount_usd": 249.00},
        mandate=step_up_mandate,
    )
    print("  Result:", broker.handle_request(ets_pay_approved))
    print(f"\nAudit log entries recorded: {len(broker.audit_log)}")


if __name__ == "__main__":
    main()
