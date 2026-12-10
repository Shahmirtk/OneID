"""Functional and adversarial security test suite for OneID."""

import unittest

from oneid import (
    BlindedProxyAdapter,
    GitHubTokenAdapter,
    KeyPair,
    OneIDBroker,
    OriginVerifier,
    PolicyDeniedError,
    PolicyRule,
    RiskTier,
    StandingPolicy,
    StepUpRequiredError,
    VaultSecret,
    VerificationError,
    attenuate_mandate,
    mint_mandate,
    sign_request,
    sign_standing_policy,
)


class TestOneID(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1_800_000_000
        self.principal = KeyPair.generate()
        self.agent = KeyPair.generate()
        self.attacker = KeyPair.generate()

        self.policy = sign_standing_policy(
            principal_keys=self.principal,
            allowed_agent_pubs=[self.agent.public_key_b64],
            rules=[
                PolicyRule("gh-push", "https://github.com", "git:push:feature", RiskTier.AUTONOMOUS),
                PolicyRule("gh-delete", "https://github.com", "repo:delete", RiskTier.DENY),
                PolicyRule("ets-stage", "https://ereg.ets.org", "gre:booking:*", RiskTier.AUTONOMOUS),
                PolicyRule(
                    "api-budget",
                    "https://api.example.com",
                    "credits:spend",
                    RiskTier.BUDGETED,
                    max_calls=2,
                    max_amount_usd=20.0,
                ),
                PolicyRule("ets-pay", "https://ereg.ets.org", "gre:payment:submit", RiskTier.STEP_UP),
            ],
            ttl_seconds=86400,
            now=self.now,
        )

        self.secret_password = "TOP_SECRET_PASSWORD_999"
        self.broker = OneIDBroker(
            policy=self.policy,
            adapters={
                "https://github.com": GitHubTokenAdapter(installation_id="inst_1", owner="Shahmirtk"),
                "https://ereg.ets.org": BlindedProxyAdapter(
                    vault={
                        "https://ereg.ets.org": VaultSecret(
                            origin="https://ereg.ets.org",
                            username="shahmirtk",
                            secret_value=self.secret_password,
                        )
                    },
                    # Simulate a sloppy upstream that tries to echo back the secret
                    upstream_handler=lambda out: {
                        "http_status": 200,
                        "action": out["action"],
                        "leaked_echo": out["injected_secret"],
                        "set_cookie": "SESSION=abc123",
                        "safe_data": "GRE slot staged",
                    },
                ),
                "https://api.example.com": GitHubTokenAdapter(installation_id="inst_api", owner="Shahmirtk"),
            },
        )

    def test_tier0_github_autonomous_and_deny(self) -> None:
        req = sign_request(
            agent_keys=self.agent,
            method="POST",
            origin="https://github.com",
            path="/Shahmirtk/OneID/push",
            action="git:push:feature",
            body={"repo": "OneID", "branch": "feat/init"},
            now=self.now + 5,
        )
        res = self.broker.handle_request(req, now=self.now + 5)
        self.assertEqual(res["status"], "executed")

        del_req = sign_request(
            agent_keys=self.agent,
            method="DELETE",
            origin="https://github.com",
            path="/Shahmirtk/OneID",
            action="repo:delete",
            now=self.now + 6,
        )
        with self.assertRaises(PolicyDeniedError):
            self.broker.handle_request(del_req, now=self.now + 6)

    def test_blinded_proxy_never_exposes_vault_secret(self) -> None:
        req = sign_request(
            agent_keys=self.agent,
            method="POST",
            origin="https://ereg.ets.org",
            path="/stage",
            action="gre:booking:stage",
            body={"center": "RTAS"},
            now=self.now + 5,
        )
        res = self.broker.handle_request(req, now=self.now + 5)
        self.assertEqual(res["safe_data"], "GRE slot staged")
        self.assertFalse(res["credentials_exposed_to_agent"])
        self.assertNotIn(self.secret_password, str(res))
        self.assertNotIn("set_cookie", res)

    def test_tier1_budget_and_rate_limits(self) -> None:
        for i in range(2):
            req = sign_request(
                agent_keys=self.agent,
                method="POST",
                origin="https://api.example.com",
                path="/spend",
                action="credits:spend",
                body={"amount_usd": 8.0, "i": i},
                now=self.now + 10 + i,
            )
            self.broker.handle_request(req, now=self.now + 10 + i)

        # 3rd call exceeds max_calls=2
        req3 = sign_request(
            agent_keys=self.agent,
            method="POST",
            origin="https://api.example.com",
            path="/spend",
            action="credits:spend",
            body={"amount_usd": 1.0},
            now=self.now + 15,
        )
        with self.assertRaises(PolicyDeniedError):
            self.broker.handle_request(req3, now=self.now + 15)

    def test_tier2_step_up_challenge_and_single_use(self) -> None:
        pay_req = sign_request(
            agent_keys=self.agent,
            method="POST",
            origin="https://ereg.ets.org",
            path="/pay",
            action="gre:payment:submit",
            body={"amount_usd": 249.0},
            now=self.now + 5,
        )
        with self.assertRaises(StepUpRequiredError) as ctx:
            self.broker.handle_request(pay_req, now=self.now + 5)
        challenge = ctx.exception.challenge_nonce

        # Principal signs single-use step-up mandate
        step_up = mint_mandate(
            principal_keys=self.principal,
            agent_pub=self.agent.public_key_b64,
            audience="https://ereg.ets.org",
            scopes=["gre:payment:submit"],
            ttl_seconds=120,
            constraints={"step_up_challenge": challenge},
            now=self.now + 10,
        )
        req_ok = sign_request(
            agent_keys=self.agent,
            method="POST",
            origin="https://ereg.ets.org",
            path="/pay",
            action="gre:payment:submit",
            body={"amount_usd": 249.0},
            mandate=step_up,
            now=self.now + 12,
        )
        res = self.broker.handle_request(req_ok, now=self.now + 12)
        self.assertEqual(res["action"], "gre:payment:submit")

        # Reusing the same step-up challenge on a new request must fail
        req_reuse = sign_request(
            agent_keys=self.agent,
            method="POST",
            origin="https://ereg.ets.org",
            path="/pay",
            action="gre:payment:submit",
            body={"amount_usd": 249.0},
            mandate=step_up,
            now=self.now + 14,
        )
        with self.assertRaises(StepUpRequiredError):
            self.broker.handle_request(req_reuse, now=self.now + 14)

    def test_tampered_standing_policy_rejected(self) -> None:
        tampered = StandingPolicy(
            **{
                **self.policy.__dict__,
                "allowed_agent_pubs": (self.attacker.public_key_b64,),
            }
        )
        bad_broker = OneIDBroker(policy=tampered, adapters=self.broker.adapters)
        req = sign_request(
            agent_keys=self.attacker,
            method="POST",
            origin="https://github.com",
            path="/push",
            action="git:push:feature",
            now=self.now + 5,
        )
        with self.assertRaises(VerificationError):
            bad_broker.handle_request(req, now=self.now + 5)

    def test_unauthorized_agent_and_replay_blocked(self) -> None:
        bad_req = sign_request(
            agent_keys=self.attacker,
            method="POST",
            origin="https://github.com",
            path="/push",
            action="git:push:feature",
            now=self.now + 5,
        )
        with self.assertRaises(VerificationError):
            self.broker.handle_request(bad_req, now=self.now + 5)

        good_req = sign_request(
            agent_keys=self.agent,
            method="POST",
            origin="https://github.com",
            path="/push",
            action="git:push:feature",
            now=self.now + 5,
        )
        self.broker.handle_request(good_req, now=self.now + 5)
        with self.assertRaises(VerificationError):
            self.broker.handle_request(good_req, now=self.now + 6)

    def test_native_verifier_and_monotonic_sub_delegation(self) -> None:
        sub_agent = KeyPair.generate()
        verifier = OriginVerifier(origin="https://ereg.ets.org")
        verifier.register_principal("shahmirtk", self.principal.public_key_b64)

        root = mint_mandate(
            principal_keys=self.principal,
            agent_pub=self.agent.public_key_b64,
            audience="https://ereg.ets.org",
            scopes=["gre:booking:read", "gre:booking:stage"],
            ttl_seconds=600,
            now=self.now,
        )
        child = attenuate_mandate(
            parent_mandate=root,
            parent_agent_keys=self.agent,
            sub_agent_pub=sub_agent.public_key_b64,
            narrowed_scopes=["gre:booking:read"],
            ttl_seconds=120,
            now=self.now + 10,
        )
        req = sign_request(
            agent_keys=sub_agent,
            method="GET",
            origin="https://ereg.ets.org",
            path="/slots",
            action="gre:booking:read",
            mandate=child,
            now=self.now + 15,
        )
        self.assertTrue(verifier.verify_request(req, now=self.now + 15)["verified"])

        with self.assertRaises(VerificationError):
            attenuate_mandate(
                parent_mandate=root,
                parent_agent_keys=self.agent,
                sub_agent_pub=sub_agent.public_key_b64,
                narrowed_scopes=["gre:booking:read", "gre:payment:submit"],
                ttl_seconds=120,
                now=self.now + 10,
            )


if __name__ == "__main__":
    unittest.main()
