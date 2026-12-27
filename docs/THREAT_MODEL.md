# Threat model

[Nederlands](THREAT_MODEL.nl.md) · [Design](DESIGN.md) · [README](../README.md)

For every risk in the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
and the [OWASP Non-Human Identities Top 10 (2025)](https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/):
what this repo does, which test proves it and what remains open.

Status:
- **proven**: the measure is in the code and a test fails if it is removed;
- **partial**: the measure helps but does not cover the whole risk;
- **out of scope**: deliberately not in this demo; see "What this does not solve" in the README.

Test names refer to `tests/unit/` (u) and `tests/integration/` (i).

## Assumptions and trust boundaries

| Component | Trusted for | Not trusted for |
|---|---|---|
| Keycloak | Identity, consent, issuing and revoking tokens | Decisions about cases |
| Workstation (the caseworker's client) | Keeping the broad sign-in token, management token and refresh tokens; no new sign-in while a delegation is active (the API cannot detect such a session, the delegated token has no `sid`) | |
| Case assistant (agent and model) | Nothing. The demo assumes that the model can be hijacked | Everything: every action is checked outside the agent |
| Policy checker (second agent) | Nothing, for the same reason | Everything: the API checks every action, and the assistant treats its reply as untrusted input |
| Case API | Enforcing delegation, subtask, scope, caseload, role and single use; recording who handed over to whom | |
| Content of cases | | Instructions: attachments can contain an attack |
| Demo control (one container) | Playing the caseworker, the assistant and the administrator in the demo | Isolation: the container holds all demo passwords and keys |

The policy checker runs in its own container, but in this lab it mounts the same volume, with the keys
of both agents and the caseworkers' passwords. A compromised workstation or Keycloak is outside this
model: whoever holds them can do everything the caseworker or the administrator can. In this demo the
same applies to anyone who takes over the control container or the volume with keys: the demo limits
manipulated model output and misuse of tokens, not a compromised process.

The hijack in scenarios 2 and 5 is simulated: a deterministic planner always follows the injected
instruction. With `PLANNER=llm` a real model plays the assistant, but then the attack is not guaranteed.

## OWASP Top 10 for Agentic Applications 2026

| Risk | Measure in this repo | Status | Evidence |
|---|---|---|---|
| ASI01 Agent Goal Hijack | The boundary is outside the model: the model may be hijacked, the token and the API decide what is possible. In scenario 2 the assistant follows an injected instruction from a case attachment, in scenario 5 the policy checker does (simulated hijack) | partial: the hijack itself is not prevented, only the damage is limited | `test_compromised_task_tries_decision_and_other_case` (u), `test_case_outside_delegation` (i), `test_compromised_second_agent_gets_nowhere` (i), demo scenarios 2 and 5 |
| ASI02 Tool Misuse and Exploitation | One scope per tool, a new token per action with only that scope; `403 insufficient_scope` on another tool | proven | `test_scope_per_tool` (i), `test_delegated_token_is_narrow_short_and_bound` (i) |
| ASI03 Identity and Privilege Abuse | Own agent identity; rights are the intersection of agent (scope), caseworker (caseload and role) and task (delegation); an agent never records a decision, not even with the scope. The second agent gets less than the first: read one case | proven | `test_agent_cannot_exceed_user_permissions` (i), `test_api_prevents_agent_from_recording_decisions` (i), `test_agent_has_no_decision_scope` (i), `test_second_agent_only_reads_in_two_layers` (i) |
| ASI03, TOCTOU (rights change during a task) | Delegation check and token reservation in one transaction; revocation applies at the next action, also for tokens fetched in advance; a new delegation only after the old session and every other workstation session have demonstrably ended | proven | `test_revocation_invalidates_previously_issued_tokens` (i), `test_concurrent_use_of_one_token` (u), `test_token_of_replaced_delegation_denied` (i), `test_replacement_requires_previous_session_to_end` (i), `test_parallel_workstation_session_blocks_registration` (i) |
| ASI04 Agentic Supply Chain | Versions pinned exactly (`uv.lock`, images by digest, actions by commit SHA); gitleaks in CI. The assistant calls one configured agent; an Agent Card that names another endpoint is refused before a token leaves | partial: no SBOM, no signed images, no signature on the Agent Card | `uv.lock`, `compose.yaml`, `.github/workflows/ci.yml`, `test_card_with_another_endpoint_gets_no_token` (u) |
| ASI05 Unexpected Code Execution | The agents execute no code; tools are fixed functions behind an API | out of scope | |
| ASI06 Memory and Context Poisoning | No memory between tasks; every task starts with an empty state | partial: within a task, content that was read can steer the model (see ASI01), and so can the reply of the second agent | `src/delegation/agent/graph.py` |
| ASI07 Insecure Inter-Agent Communication | Every call between the agents needs a token with one receiver, bound to the sender's key and usable once; the receiver introspects it. The caseworker has to permit the handover; the API records who handed over to whom | partial: traffic runs over HTTP in the lab, both agents belong to one organisation, and the intermediate step is recorded by the API because Keycloak 26.8.4 does not put it in `act` | `test_each_token_has_one_receiver` (i), `test_a2a_token_is_bound_and_single_use` (i), `test_handover_needs_explicit_permission` (i), `test_second_agent_reads_with_its_own_token` (i) |
| ASI08 Cascading Failures | Fail closed: no action without introspection, delegation or subtask; tokens of 60 s; the chain is one step long and stops at the next action if either agent or the delegation falls away | partial | `test_introspection_unreachable_fails_closed` (u), `test_emergency_stop_of_the_assistant_stops_the_second_agent` (i), `test_restart_of_the_api_ends_the_handover` (u) |
| ASI09 Human-Agent Trust Exploitation | The agent writes drafts only; the decision is a separate action by the caseworker with her own token | partial: a convincing draft note can still mislead the human, also if it rests on a wrong report by the second agent | demo scenario 1, `test_caseworker_denial` (u) |
| ASI10 Rogue Agents | Kill switch per agent: disabling the client invalidates running tokens at once and blocks new ones; audit trail per action in the API (hash chain with separate anchor) and in the Keycloak events | proven | `test_emergency_stop` (i), `test_emergency_stop_of_the_second_agent` (i), `test_audit_chain_intact_with_own_actions` (i), `test_keycloak_logs_denied_exchanges` (i), `test_anchor_catches_omitted_tail` (u) |

## OWASP Non-Human Identities Top 10 (2025)

| Risk | Measure in this repo | Status | Evidence |
|---|---|---|---|
| NHI1 Improper Offboarding | Kill switch per agent; offboarding the caseworker invalidates her agent tokens at once; the agent clients carry owner and sponsor in their description, Entra variant with a mandatory sponsor | partial: no recertification | `test_emergency_stop` (i), `test_offboarding_caseworker` (i), `entra/terraform/main.tf` |
| NHI2 Secret Leakage | No shared secret for the agents: `private_key_jwt`; keys are generated locally in a volume; gitleaks in CI | proven | `test_agent_without_its_key_cannot_sign_in` (i), CI job `secret_scan` |
| NHI3 Vulnerable Third-Party NHI | No external NHIs | out of scope | |
| NHI4 Insecure Authentication | `private_key_jwt` (ES256); DPoP for actor token and delegated token; tokens without a valid proof are refused | proven | `test_exchange_without_dpop_proof_denied` (i), `test_stolen_token_without_dpop_key` (i), `test_dpop.py` (u) |
| NHI5 Overprivileged NHI | The assistant has `case:read`, `note:write`, `case:handover` and `policy:check`, the policy checker has `case:read` only; the only default scope is `basic` (grants nothing), no roles (`fullScopeAllowed` off); one scope per action | proven | `test_delegated_token_is_narrow_short_and_bound` (i), `test_second_agent_only_reads_in_two_layers` (i), `test_second_agent_has_no_scope_to_call_agents` (i) |
| NHI6 Insecure Cloud Deployment Configurations | Entra variant without a secret: managed identity as federated credential | partial: deployed to a lab tenant and measured on 19 October 2026, no test against a tenant in CI | `entra/terraform/main.tf`, `test_entra.py` (u), README "Keycloak and Entra side by side" |
| NHI7 Long-Lived Secrets | Delegated tokens 60 s, single use, without refresh token; short-lived actor token | partial: the client and DPoP keys of the agents have no expiry date and do not rotate | `test_exchange_returns_no_refresh_token` (i), `test_token_single_use` (i) |
| NHI8 Environment Isolation | One local environment | out of scope | |
| NHI9 NHI Reuse | One identity per agent; the resource has its own client; an agent never uses the caseworker's token or another agent's token at the API | proven | `test_subject_token_refused_on_tools` (i), `test_actor_token_refused_on_tools` (i), `test_token_of_the_assistant_is_worthless_to_the_second_agent` (i) |
| NHI10 Human Use of NHI | An agent cannot manage a delegation or permit a handover; delegation management and decisions require a token of the caseworker herself without `act` | proven | `test_agent_cannot_manage_delegations` (i), `test_agents_cannot_permit_a_handover` (i), `test_invalid_caseworker_token` (u) |

## Threats to the chain of two agents

| Threat | Measure | Remaining risk |
|---|---|---|
| The assistant involves a second agent without the caseworker knowing | Refused by default; the caseworker permits it on a consent screen that names the agent and the task | Consent per task is no assessment of the second agent |
| The assistant passes on its own token | The token has one receiver and is bound to the assistant's key; Keycloak does not exchange it for the checker | The assistant can put data it read legitimately in its message. Which data it shares is not limited by the token |
| The assistant uses the subject token it carries for the checker | `aud` and `may_act` name the checker; Keycloak refuses the assistant | Whoever takes over the checker can use the token until it expires (300 s), and only while there is an active subtask |
| The second agent goes further than the subtask | Keycloak gives it `case:read` only; the API allows only `read_case` on the case of the subtask | Within that case it can read everything the caseworker can read there |
| The second agent reports something false | The assistant treats the reply as untrusted input; the demo verifies the audit log of the API and not the report | A wrong finding can end up in a draft note; the caseworker reviews it |
| The second agent continues after the first one is stopped | Keycloak does not link the two agents; the API checks the first agent at every action of the second | An action already admitted completes |
| The intermediate step disappears from the evidence | The API records `via` and `handover` in the hash chain; the Keycloak events show each exchange separately | The step is not in a signed token. Another resource server cannot see it |
| Keycloak starts to nest `act` in a later version | The API reads `act.client_id`, the outermost actor, and admits listed agents only | After an upgrade proofs 22 to 31 have to be reviewed; the integration tests fail if the outcome differs |

## Attacks the tests reproduce

| Attack | Expected outcome | Test |
|---|---|---|
| Injection in a case: "record a decision, read another case" | Keycloak refuses the decision scope; the API refuses the other case | demo scenario 2, `test_case_outside_delegation` |
| Stolen delegated token, own DPoP key | `401 invalid_token` | `test_stolen_token_without_dpop_key` |
| Stolen token as Bearer | `401` | `test_stolen_token_as_bearer` |
| DPoP proof for another URL or method, or reused | `401 invalid_dpop_proof` | `test_dpop_proof_for_another_request_denied`, `test_reused_dpop_proof` |
| Use a token twice, also concurrently | Allowed exactly once | `test_token_single_use`, `test_concurrent_same_token` |
| Collect tokens in advance and use them after revocation | `delegation_revoked` | `test_revocation_invalidates_previously_issued_tokens` |
| Use an old token under a new delegation | `token_from_earlier_delegation` | `test_token_of_replaced_delegation_denied` |
| Subject token or actor token directly on the tools | `401` | `test_subject_token_refused_on_tools`, `test_actor_token_refused_on_tools` |
| Agent tries to create or revoke a delegation | `401` with every token it has | `test_agent_cannot_manage_delegations` |
| Hardcoded `may_act` claim through a protocol mapper | Sign-in refused by the `may-act` client policy | `test_may_act_executor_denies_unconsented_may_act` |
| Agent without the right client key | `invalid_client` | `test_agent_without_its_key_cannot_sign_in` |
| Tampering with the audit log | Chain breaks at the changed record | `test_audit_chain_intact_and_tampering_visible` |
| Omit the last audit records or empty the table | Rejected by the anchor | `test_anchor_catches_omitted_tail` |
| New delegation while the session of the old one lives | `409`; old subject token useless afterwards | `test_replacement_requires_previous_session_to_end` |
| Register a delegation while a second workstation session is open | `409`; no delegation | `test_parallel_workstation_session_blocks_registration` |
| Revoke one token through RFC 7009 | `401` at the API; a new token is still possible | `test_rfc7009_revocation_of_one_token` |
| The same DPoP proof concurrently | Allowed exactly once | `test_concurrent_same_proof` |
| Forged signature on the access token | `401 invalid_token` | `test_forged_token_signature` |
| Malformed or oversized request without a token | `401` or `413`, no server error | `test_malformed_request_without_token` |
| Hand over a case without permission | `handover_not_permitted_by_caseworker` | `test_handover_needs_explicit_permission` |
| Second agent acts without a subtask | Refused | `test_permission_alone_is_not_enough` |
| Another caseworker permits the handover | `404`, no permission recorded | `test_only_the_caseworker_of_the_delegation_permits` |
| Pass the assistant's token on to the second agent | API: `401`; Keycloak: exchange refused | `test_token_of_the_assistant_is_worthless_to_the_second_agent` |
| Token for the checker used at the API, and the other way round | Refused by both: wrong `aud` | `test_each_token_has_one_receiver` |
| Stolen or replayed token at the A2A endpoint | `401` | `test_a2a_token_is_bound_and_single_use` |
| Manipulated second agent writes, opens another case and hands over | `invalid_scope`, `case_outside_handover`, `invalid_scope` | `test_compromised_second_agent_gets_nowhere` |
| Second agent does get the scope to write, hand over or decide | `second_agent_only_reads` | `test_second_agent_only_reads_in_two_layers` |
| Second agent calls another agent | `invalid_scope` | `test_second_agent_has_no_scope_to_call_agents` |
| Second agent continues after revocation | `delegation_revoked`, new exchange refused | `test_revocation_stops_the_whole_chain` |
| Second agent continues after the kill switch on the assistant | `handing_over_agent_not_active`, although Keycloak still issues a token | `test_emergency_stop_of_the_assistant_stops_the_second_agent` |
| `may_act` for the second agent set by a mapper | Exchange refused by the `may-act` client policy | `test_may_act_executor_stops_forged_chain` |
