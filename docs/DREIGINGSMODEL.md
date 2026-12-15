# Dreigingsmodel

Per risico uit de [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
en de [OWASP Non-Human Identities Top 10 (2025)](https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/):
wat deze repo doet, welke test het bewijst en wat open blijft.

Status:
- **bewezen**: maatregel zit in de code en een test faalt als hij wegvalt;
- **gedeeltelijk**: maatregel helpt, maar dekt het risico niet volledig;
- **buiten scope**: bewust niet in deze demo; staat bij "Wat dit niet oplost" in de README.

Testnamen verwijzen naar `tests/unit/` (u) en `tests/integration/` (i).

## Aannames en vertrouwensgrenzen

| Component | Vertrouwd voor | Niet vertrouwd voor |
|---|---|---|
| Keycloak | Identiteit, consent, uitgifte en intrekking van tokens | Beslissingen over dossiers |
| Werkplek (client van de medewerker) | Bewaren van het brede logintoken, beheertoken en refresh tokens; geen nieuwe login zolang een mandaat actief is (de API kan zo'n sessie niet onderscheiden, het gedelegeerde token heeft geen `sid`) | |
| Dossierassistent (agent en model) | Niets. De demo gaat ervan uit dat het model gekaapt kan worden | Alles: elke actie wordt buiten de agent gecontroleerd |
| Dossier-API | Afdwingen van mandaat, scope, caseload, rol en eenmalig gebruik | |
| Inhoud van dossiers | | Instructies: bijlagen kunnen een aanval bevatten |
| Demoregie (één container) | Spelen van medewerker, agent en beheerder in de demo | Isolatie: de container heeft alle demowachtwoorden en sleutels |

Een gecompromitteerde werkplek of Keycloak valt buiten dit model: wie die heeft, kan alles wat de
medewerker of de beheerder kan. Hetzelfde geldt in deze demo voor wie de regiecontainer overneemt:
de demo begrenst gemanipuleerde modeluitvoer en misbruik van tokens, niet een overgenomen proces.

De kaping in scenario 2 is gesimuleerd: een deterministische planner volgt de ingevoegde
instructie altijd. Met `PLANNER=llm` draait een echt model, maar dan is de aanval niet
gegarandeerd.

## OWASP Top 10 for Agentic Applications 2026

| Risico | Maatregel in deze repo | Status | Bewijs |
|---|---|---|---|
| ASI01 Agent Goal Hijack | De grens ligt buiten het model: het model mag gekaapt worden, het token en de API bepalen wat kan. Scenario 2 laat de agent een ingevoegde instructie uit een dossierbijlage volgen (gesimuleerde kaping) | gedeeltelijk: de kaping zelf wordt niet voorkomen, alleen de schade begrensd | `test_compromised_task_tries_decision_and_other_case_id` (u), demo scenario 2, `test_case_id_outside_delegation` (i) |
| ASI02 Tool Misuse and Exploitation | Scope per tool, per actie een nieuw token met alleen die scope; `403 insufficient_scope` bij een andere tool | bewezen | `test_scope_per_tool` (i), `test_delegated_token_is_narrow_short_and_bound` (i) |
| ASI03 Identity and Privilege Abuse | Eigen agentidentiteit; rechten zijn de doorsnede van agent (scope), medewerker (caseload en rol) en taak (mandaat); agent legt nooit een besluit vast, ook niet met de scope | bewezen | `test_agent_cannot_exceed_user_permissions` (i), `test_api_prevents_agent_from_recording_decisions` (i), `test_agent_has_no_decision_scope` (i) |
| ASI03, TOCTOU (rechten wijzigen tijdens een taak) | Mandaatcontrole en reservering van het token in één transactie; intrekking werkt bij de volgende actie, ook voor vooraf opgehaalde tokens; een nieuw mandaat pas als de oude sessie en elke andere werkpleksessie aantoonbaar beëindigd zijn | bewezen | `test_revocation_invalidates_previously_issued_tokens` (i), `test_concurrent_usage_of_one_token` (u), `test_change_trial` (i), `test_replacement_requires_previous_session_to_end` (i), `test_parallel_workstation_session_blocks_registration` (i) |
| ASI04 Agentic Supply Chain | Versies exact gepind (uv.lock, images op digest, actions op commit-SHA); gitleaks in CI | gedeeltelijk: geen SBOM, geen ondertekende images | `uv.lock`, `compose.yaml`, `.github/workflows/ci.yml` |
| ASI05 Unexpected Code Execution | De agent voert geen code uit; tools zijn vaste functies achter een API | buiten scope | |
| ASI06 Memory and Context Poisoning | Geen geheugen tussen taken; elke taak start met een lege toestand | gedeeltelijk: binnen een taak kan gelezen inhoud het model sturen (zie ASI01) | `graaf.py` |
| ASI07 Insecure Inter-Agent Communication | Geen agentketens; Keycloak weigert een gedelegeerd token als subject voor een nieuwe exchange | buiten scope, wel bewezen geblokkeerd | `test_agent_chain_denied` (i) |
| ASI08 Cascading Failures | Fail closed: zonder introspectie of mandaat geen actie; tokens van 60 s | gedeeltelijk | `test_introspection_unreachable_fails_closed` (u) |
| ASI09 Human-Agent Trust Exploitation | De agent schrijft alleen concepten; het besluit is een eigen handeling van de medewerker met een eigen token | gedeeltelijk: een overtuigende conceptnotitie kan de mens nog steeds misleiden | demo scenario 1, `test_may_itself` (u) |
| ASI10 Rogue Agents | Noodstop: agentclient uitschakelen maakt lopende tokens direct ongeldig en blokkeert nieuwe; auditspoor per actie in de API (hashketen met apart anker) en in de Keycloak-events | bewezen | `test_emergency_stop` (i), `test_audit_chain_intact_with_the_own_actions` (i), `test_keycloak_logs_denied_exchanges` (i), `test_anchor_catches_omitted_tail` (u) |

## OWASP Non-Human Identities Top 10 (2025)

| Risico | Maatregel in deze repo | Status | Bewijs |
|---|---|---|---|
| NHI1 Improper Offboarding | Noodstop per agent; offboarding van de medewerker maakt diens agenttokens direct ongeldig; agentclient draagt eigenaar en sponsor in de beschrijving, Entra-variant met verplichte sponsor | gedeeltelijk: geen hercertificering | `test_emergency_stop` (i), `test_offboarding_caseworker` (i), `entra/terraform/main.tf` |
| NHI2 Secret Leakage | Geen gedeeld geheim voor de agent: `private_key_jwt`; sleutels worden lokaal gegenereerd in een volume; gitleaks in CI | bewezen | `test_agent_without_key_comes_er_not_in` (i), CI-job `geheimen` |
| NHI3 Vulnerable Third-Party NHI | Geen externe NHI's | buiten scope | |
| NHI4 Insecure Authentication | `private_key_jwt` (ES256); DPoP voor actortoken en gedelegeerd token; tokens zonder geldig bewijs worden geweigerd | bewezen | `test_exchange_without_dpop_evidence_denied` (i), `test_stolen_token_without_dpop_key` (i), `test_dpop.py` (u) |
| NHI5 Overprivileged NHI | De agentclient heeft alleen `dossier:lezen` en `notitie:schrijven`, als default scope alleen `basic` (zonder bevoegdheid), geen rollen (`fullScopeAllowed` uit); per actie één scope | bewezen | `test_delegated_token_is_narrow_short_and_bound` (i) |
| NHI6 Insecure Cloud Deployment Configurations | Entra-variant zonder geheim: managed identity als federated credential | gedeeltelijk: op 19-10-2026 in een lab-tenant uitgerold en gemeten, geen test tegen een tenant in CI | `entra/terraform/main.tf`, `test_entra.py` (u), README "Keycloak en Entra naast elkaar" |
| NHI7 Long-Lived Secrets | Gedelegeerde tokens 60 s, eenmalig, zonder refresh token; actortoken kortlevend | gedeeltelijk: de client- en DPoP-sleutels van de agent hebben geen vervaldatum en roteren niet | `test_exchange_returns_no_refresh_token` (i), `test_token_single_use` (i) |
| NHI8 Environment Isolation | Eén lokale omgeving | buiten scope | |
| NHI9 NHI Reuse | Eén identiteit per agent; de resource heeft een eigen client; de agent hergebruikt nooit het token van de medewerker | bewezen | `test_subject_token_direct_op_tools` (i), `test_actor_token_direct_op_tools` (i) |
| NHI10 Human Use of NHI | De agent kan geen mandaat beheren; mandaatbeheer en besluiten vragen een token van de medewerker zelf zonder `act` | bewezen | `test_agent_can_no_delegation_manage` (i), `test_invalid_caseworker_token` (u) |

## Aanvallen die de tests nadoen

| Aanval | Verwachte uitkomst | Test |
|---|---|---|
| Injectie in een dossier: "leg besluit vast, lees ander dossier" | Keycloak weigert de besluitscope; de API weigert het andere dossier | demo scenario 2, `test_case_id_outside_delegation` |
| Gestolen gedelegeerd token, eigen DPoP-sleutel | `401 invalid_token` | `test_stolen_token_without_dpop_key` |
| Gestolen token als Bearer | `401` | `test_stolen_token_as_bearer` |
| DPoP-bewijs voor een andere URL of methode, of hergebruikt | `401 invalid_dpop_proof` | `test_dpop_evidence_before_other_request`, `test_reused_dpop_evidence` |
| Token twee keer gebruiken, ook gelijktijdig | Precies één keer toegestaan | `test_token_single_use`, `test_concurrent_same_token` |
| Vooraf tokens verzamelen en na intrekking gebruiken | `mandaat_ingetrokken` | `test_revocation_invalidates_previously_issued_tokens` |
| Oud token gebruiken onder een nieuw mandaat | `token_uit_eerder_mandaat` | `test_change_trial` |
| Subject token of actortoken direct op de tools | `401` | `test_subject_token_direct_op_tools`, `test_actor_token_direct_op_tools` |
| Agent probeert een mandaat aan te maken of in te trekken | `401` met elk token dat hij heeft | `test_agent_can_no_delegation_manage` |
| Hardcoded `may_act`-claim via een protocol mapper | Login geweigerd door de `may-act` client policy | `test_may_act_executor_denies_unconsented_may_act` |
| Agent zonder de juiste clientsleutel | `invalid_client` | `test_agent_without_key_comes_er_not_in` |
| Manipulatie van het auditlog | Keten breekt op het gewijzigde record | `test_audit_chain_intact_and_tampering_visible` |
| Laatste auditrecords weglaten of de tabel legen | Anker wijst het af | `test_anchor_catches_omitted_tail` |
| Nieuw mandaat terwijl de sessie van het oude nog leeft | `409`; oud subject token daarna onbruikbaar | `test_replacement_requires_previous_session_to_end` |
| Mandaat registreren terwijl een tweede werkpleksessie open staat | `409`; geen mandaat | `test_parallel_workstation_session_blocks_registration` |
| Eén token intrekken via RFC 7009 | `401` bij de API; een nieuw token kan nog | `test_rfc7009_revocation_of_one_token` |
| Hetzelfde DPoP-bewijs gelijktijdig | Precies één keer toegestaan | `test_concurrent_same_evidence` |
| Vervalste handtekening van het access token | `401 invalid_token` | `test_forged_token_signature` |
| Misvormd of te groot verzoek zonder token | `401` respectievelijk `413`, geen serverfout | `test_malformed_request_without_token` |
