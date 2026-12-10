# OneID Proof Model: Proving "I Am Me" & "My Agent Is Really Mine"

## 1. The Two Separate Trust Problems

Every agentic action on the web requires answering two distinct cryptographic questions without ever sharing a password:

1. **Proof of Principal ("I am me"):** How does a site—or your own Broker—know that *you* (the real human account owner) authorized a policy or action?
2. **Proof of Ownership ("My agent is really mine"):** How does the world know that *this specific AI runtime* is the one you enrolled, and not a spoofed bot, a stolen token, or a hijacked script?

---

## 2. Half 1: How You Prove "I Am Me" (Zero Passwords)

### 2.1 Hardware-Backed Root Key (Passkey / Secure Enclave)
Your root identity is an asymmetric key pair generated inside your phone's hardware security module (Secure Enclave on iOS, StrongBox/Titan M on Android, TPM on desktop) and gated by biometrics (WebAuthn / Passkey).
- Your private key **never leaves the chip** and is never sent to any website or AI agent.
- Proving "I am me" means signing a challenge with that hardware key—turning identity from *something you remember* (a password) into *cryptographic possession + physical presence*.

### 2.2 Pairwise Derived Keys (Multi-Identity Hygiene)
Managing multiple identities (personal, studio, client accounts) shouldn't expose one global key everywhere:
- From your hardware root, OneID derives **compartmentalized, pairwise public keys** per origin or identity profile (e.g., `github.com` sees `pub_gh`, `ereg.ets.org` sees `pub_ets`).
- Sites cannot correlate your activity across domains, and revoking one profile never breaks the others.

### 2.3 Bridging Real-World Identity (For Portals Like ETS)
Some sites don't just care that you're the same returning key—they care about your legal identity (name, DOB, passport).
- **Short term (Adapter model):** You prove "I am me" to *your* OneID Broker using your Passkey; your Broker already holds your verified session or vaulted login for ETS and acts as your blinded proxy.
- **Long term (Verifiable Credentials):** Your wallet attaches selectively disclosed, cryptographically signed claims (e.g., from a government eID or university issuer) directly to your Passkey proof—no form re-typing required.

### 2.4 Device Loss & Multi-Device Recovery
If you lose your phone, your identity can't vanish:
- **Synced Passkeys** (iCloud Keychain / Google Password Manager) or **2-of-3 Social/Hardware Recovery** (phone + laptop + offline hardware recovery key) let you rotate your root key and automatically invalidate all old Standing Policies.

---

## 3. Half 2: How You Prove "My Agent Is Really Mine"

Proving an agent belongs to you is harder than proving you are you, because **AI agents run on someone else's cloud servers** and can be spun up, torn down, or attacked by prompt injection.

OneID solves this with a **four-layer binding**:

### Layer 1: Ephemeral Agent Keypair (Born Inside the Runtime)
When an agent session starts (e.g., a cloud sandbox or local daemon), it generates its own Ed25519 key pair (`agent_pub`, `agent_priv`). `agent_priv` stays in memory inside that runtime and is never exported.

### Layer 2: One-Time Enrollment Ceremony (Human -> Agent Binding)
To claim an agent as "yours," you run a 5-second pairing ceremony (like pairing Apple Watch or scanning a WhatsApp Web QR code):
1. The agent displays a short pairing code / deep link containing its `agent_pub` and metadata (runtime provider, session ID, expiration).
2. On your phone, you tap Approve with your Passkey—signing a **Standing Policy** (or **Agent Enrollment Certificate**) that binds `principal_pub -> agent_pub`.
3. From that moment on, the agent is cryptographically tied to you until the enrollment expires or you hit **Revoke**.

### Layer 3: Proof-of-Possession on Every Request (Anti-Theft)
Every outbound call the agent makes is signed with `agent_priv` over the HTTP method, URL, body hash, timestamp, and single-use nonce (RFC 9421).
- Even if a malicious server steals the agent's Standing Policy or Mandate Token from logs, **they cannot use it**, because they don't hold `agent_priv`.

### Layer 4: Runtime / Operator Attestation (Anti-Spoofing & Anti-Bot)
How does a third-party site know `agent_pub` is a legitimate, sandboxed Gemini/Claude/local agent and not malware running on a compromised botnet?
- **Operator Co-Signature (IETF Web Bot Auth alignment):** The agent platform (e.g., Google, Anthropic, or your self-hosted runner) co-signs the agent's public key using its published `/.well-known` JWKS key directory—attesting *"this key belongs to a real isolated agent runtime operated by us."*
- **Deterministic Policy Boundary (Anti-Hijack):** Even if a webpage prompt-injects *your own* real agent, the **OneID Broker** (running outside the LLM's control) enforces your Tier 0/1/2 Standing Policy and blocks any Tier 2 cliff (payment, deletion, credential change) until your phone signs a fresh single-use Step-Up challenge.

---

## 4. Putting Both Halves Together: The Complete Proof Chain

```text
[Phone Hardware Passkey]
   ── signs ──▶ Standing Policy / Enrollment Cert (binds principal_pub -> agent_pub + Tier 0/1/2 rules)
                    │
                    ▼
[Cloud Agent Runtime (holds agent_priv in memory)]
   ── signs every request (RFC 9421 PoP + Nonce) ──▶ [OneID Broker / Native Site]
                                                          │
                                                          ├─ Verifies Principal signature (You are you)
                                                          ├─ Verifies Agent PoP + Operator attestation (Agent is yours)
                                                          ├─ Checks Tier 0/1 rules & budgets (No approval fatigue)
                                                          └─ Triggers Phone Step-Up ONLY at Tier 2 cliffs
```
