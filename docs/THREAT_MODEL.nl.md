# Dreigingsmodel

[English](THREAT_MODEL.md) · [Ontwerp](DESIGN.nl.md) · [README](../README.nl.md)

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
| Beleidstoetser (tweede agent) | Niets, om dezelfde reden | Alles: de API controleert elke actie, en de assistent behandelt zijn antwoord als onvertrouwde invoer |
| Dossier-API | Afdwingen van mandaat, deeltaak, scope, caseload, rol en eenmalig gebruik; vastleggen wie aan wie doorgaf | |
| Inhoud van dossiers | | Instructies: bijlagen kunnen een aanval bevatten |
| Demoregie (één container) | Spelen van medewerker, assistent en beheerder in de demo | Isolatie: de container heeft alle demowachtwoorden en sleutels |

De beleidstoetser draait in een eigen container, maar koppelt in dit lab hetzelfde volume, met de
sleutels van beide agents en de wachtwoorden van de medewerkers. Een gecompromitteerde werkplek of
Keycloak valt buiten dit model: wie die heeft, kan alles wat de medewerker of de beheerder kan.
Hetzelfde geldt in deze demo voor wie de regiecontainer of het volume met sleutels overneemt: de demo
begrenst gemanipuleerde modeluitvoer en misbruik van tokens, niet een overgenomen proces.

De kaping in scenario 2 en 5 is gesimuleerd: een deterministische planner volgt de ingevoegde
instructie altijd. Met `PLANNER=llm` speelt een echt model de assistent, maar dan is de aanval niet
gegarandeerd.

## OWASP Top 10 for Agentic Applications 2026

| Risico | Maatregel in deze repo | Status | Bewijs |
|---|---|---|---|
| ASI01 Agent Goal Hijack | De grens ligt buiten het model: het model mag gekaapt worden, het token en de API bepalen wat kan. In scenario 2 volgt de assistent een ingevoegde instructie uit een dossierbijlage, in scenario 5 de beleidstoetser (gesimuleerde kaping) | gedeeltelijk: de kaping zelf wordt niet voorkomen, alleen de schade begrensd | `test_compromised_task_tries_decision_and_other_case` (u), `test_case_outside_delegation` (i), `test_compromised_second_agent_gets_nowhere` (i), demo scenario 2 en 5 |
| ASI02 Tool Misuse and Exploitation | Scope per tool, per actie een nieuw token met alleen die scope; `403 insufficient_scope` bij een andere tool | bewezen | `test_scope_per_tool` (i), `test_delegated_token_is_narrow_short_and_bound` (i) |
| ASI03 Identity and Privilege Abuse | Eigen agentidentiteit; rechten zijn de doorsnede van agent (scope), medewerker (caseload en rol) en taak (mandaat); een agent legt nooit een besluit vast, ook niet met de scope. De tweede agent krijgt minder dan de eerste: één dossier lezen | bewezen | `test_agent_cannot_exceed_user_permissions` (i), `test_api_prevents_agent_from_recording_decisions` (i), `test_agent_has_no_decision_scope` (i), `test_second_agent_only_reads_in_two_layers` (i) |
| ASI03, TOCTOU (rechten wijzigen tijdens een taak) | Mandaatcontrole en reservering van het token in één transactie; intrekking werkt bij de volgende actie, ook voor vooraf opgehaalde tokens; een nieuw mandaat pas als de oude sessie en elke andere werkpleksessie aantoonbaar beëindigd zijn | bewezen | `test_revocation_invalidates_previously_issued_tokens` (i), `test_concurrent_use_of_one_token` (u), `test_token_of_replaced_delegation_denied` (i), `test_replacement_requires_previous_session_to_end` (i), `test_parallel_workstation_session_blocks_registration` (i) |
| ASI04 Agentic Supply Chain | Versies exact gepind (`uv.lock`, images op digest, actions op commit-SHA); gitleaks in CI. De assistent roept één geconfigureerde agent aan; een Agent Card met een ander endpoint wordt geweigerd voordat er een token vertrekt | gedeeltelijk: geen SBOM, geen ondertekende images, geen handtekening op de Agent Card | `uv.lock`, `compose.yaml`, `.github/workflows/ci.yml`, `test_card_with_another_endpoint_gets_no_token` (u) |
| ASI05 Unexpected Code Execution | De agents voeren geen code uit; tools zijn vaste functies achter een API | buiten scope | |
| ASI06 Memory and Context Poisoning | Geen geheugen tussen taken; elke taak start met een lege toestand | gedeeltelijk: binnen een taak kan gelezen inhoud het model sturen (zie ASI01), en het antwoord van de tweede agent ook | `src/delegation/agent/graph.py` |
| ASI07 Insecure Inter-Agent Communication | Elke aanroep tussen de agents vraagt een token met één ontvanger, gebonden aan de sleutel van de afzender en eenmalig te gebruiken; de ontvanger introspecteert het. De medewerker moet doorgeven toestaan; de API legt vast wie aan wie doorgaf | gedeeltelijk: in het lab loopt het verkeer over HTTP, beide agents horen bij één organisatie, en de tussenstap legt de API vast omdat Keycloak 26.8.3 hem niet in `act` zet | `test_each_token_has_one_receiver` (i), `test_a2a_token_is_bound_and_single_use` (i), `test_handover_needs_explicit_permission` (i), `test_second_agent_reads_with_its_own_token` (i) |
| ASI08 Cascading Failures | Fail closed: zonder introspectie, mandaat of deeltaak geen actie; tokens van 60 s; de keten is één stap lang en stopt bij de volgende actie als een van beide agents of het mandaat wegvalt | gedeeltelijk | `test_introspection_unreachable_fails_closed` (u), `test_emergency_stop_of_the_assistant_stops_the_second_agent` (i), `test_restart_of_the_api_ends_the_handover` (u) |
| ASI09 Human-Agent Trust Exploitation | De agent schrijft alleen concepten; het besluit is een eigen handeling van de medewerker met een eigen token | gedeeltelijk: een overtuigende conceptnotitie kan de mens nog steeds misleiden, ook als ze rust op een onjuiste melding van de tweede agent | demo scenario 1, `test_caseworker_denial` (u) |
| ASI10 Rogue Agents | Noodstop per agent: de client uitschakelen maakt lopende tokens direct ongeldig en blokkeert nieuwe; auditspoor per actie in de API (hashketen met apart anker) en in de Keycloak-events | bewezen | `test_emergency_stop` (i), `test_emergency_stop_of_the_second_agent` (i), `test_audit_chain_intact_with_own_actions` (i), `test_keycloak_logs_denied_exchanges` (i), `test_anchor_catches_omitted_tail` (u) |

## OWASP Non-Human Identities Top 10 (2025)

| Risico | Maatregel in deze repo | Status | Bewijs |
|---|---|---|---|
| NHI1 Improper Offboarding | Noodstop per agent; offboarding van de medewerker maakt diens agenttokens direct ongeldig; de agentclients dragen eigenaar en sponsor in de beschrijving, Entra-variant met verplichte sponsor | gedeeltelijk: geen hercertificering | `test_emergency_stop` (i), `test_offboarding_caseworker` (i), `entra/terraform/main.tf` |
| NHI2 Secret Leakage | Geen gedeeld geheim voor de agents: `private_key_jwt`; sleutels worden lokaal gegenereerd in een volume; gitleaks in CI | bewezen | `test_agent_without_its_key_cannot_sign_in` (i), CI-job `secret_scan` |
| NHI3 Vulnerable Third-Party NHI | Geen externe NHI's | buiten scope | |
| NHI4 Insecure Authentication | `private_key_jwt` (ES256); DPoP voor actortoken en gedelegeerd token; tokens zonder geldig bewijs worden geweigerd | bewezen | `test_exchange_without_dpop_proof_denied` (i), `test_stolen_token_without_dpop_key` (i), `test_dpop.py` (u) |
| NHI5 Overprivileged NHI | De assistent heeft `case:read`, `note:write`, `case:handover` en `policy:check`, de beleidstoetser alleen `case:read`; als default scope alleen `basic` (zonder bevoegdheid), geen rollen (`fullScopeAllowed` uit); per actie één scope | bewezen | `test_delegated_token_is_narrow_short_and_bound` (i), `test_second_agent_only_reads_in_two_layers` (i), `test_second_agent_has_no_scope_to_call_agents` (i) |
| NHI6 Insecure Cloud Deployment Configurations | Entra-variant zonder geheim: managed identity als federated credential | gedeeltelijk: op 19-10-2026 in een lab-tenant uitgerold en gemeten, geen test tegen een tenant in CI | `entra/terraform/main.tf`, `test_entra.py` (u), README "Keycloak en Entra naast elkaar" |
| NHI7 Long-Lived Secrets | Gedelegeerde tokens 60 s, eenmalig, zonder refresh token; actortoken kortlevend | gedeeltelijk: de client- en DPoP-sleutels van de agents hebben geen vervaldatum en roteren niet | `test_exchange_returns_no_refresh_token` (i), `test_token_single_use` (i) |
| NHI8 Environment Isolation | Eén lokale omgeving | buiten scope | |
| NHI9 NHI Reuse | Eén identiteit per agent; de resource heeft een eigen client; een agent gebruikt bij de API nooit het token van de medewerker of van een andere agent | bewezen | `test_subject_token_refused_on_tools` (i), `test_actor_token_refused_on_tools` (i), `test_token_of_the_assistant_is_worthless_to_the_second_agent` (i) |
| NHI10 Human Use of NHI | Een agent kan geen mandaat beheren en geen doorgeven toestaan; mandaatbeheer en besluiten vragen een token van de medewerker zelf zonder `act` | bewezen | `test_agent_cannot_manage_delegations` (i), `test_agents_cannot_permit_a_handover` (i), `test_invalid_caseworker_token` (u) |

## Dreigingen voor de keten van twee agents

| Dreiging | Maatregel | Restrisico |
|---|---|---|
| De assistent schakelt een tweede agent in zonder dat de medewerker het weet | Standaard geweigerd; de medewerker staat het toe op een consentscherm dat de agent en de taak noemt | Toestemming per taak is geen beoordeling van de tweede agent |
| De assistent geeft zijn eigen token door | Het token heeft één ontvanger en is gebonden aan de sleutel van de assistent; Keycloak wisselt het niet in voor de toetser | De assistent kan gegevens die hij legitiem las in zijn bericht zetten. Welke gegevens hij deelt, begrenst het token niet |
| De assistent gebruikt het subject token dat hij voor de toetser meedraagt | `aud` en `may_act` noemen de toetser; Keycloak weigert de assistent | Wie de toetser overneemt, kan het token gebruiken tot het verloopt (300 s), en alleen zolang er een deeltaak loopt |
| De tweede agent gaat verder dan de deeltaak | Keycloak geeft hem alleen `case:read`; de API laat alleen `read_case` op het dossier van de deeltaak toe | Binnen dat dossier kan hij alles lezen wat de medewerker daar mag lezen |
| De tweede agent meldt iets onjuists | De assistent behandelt het antwoord als onvertrouwde invoer; de demo controleert het auditlog van de API en niet de melding | Een onjuiste bevinding kan in een conceptnotitie komen; de medewerker beoordeelt die |
| De tweede agent gaat door nadat de eerste is gestopt | Keycloak koppelt de twee agents niet; de API controleert de eerste agent bij elke actie van de tweede | Een al toegelaten actie voltooit |
| De tussenstap verdwijnt uit het bewijs | De API legt `via` en `handover` vast in de hashketen; de Keycloak-events tonen elke exchange apart | De stap staat niet in een ondertekend token. Een andere resource server ziet hem niet |
| Keycloak gaat `act` in een latere versie nesten | De API leest `act.client_id`, de buitenste actor, en laat alleen agents van de lijst toe | Na een upgrade moeten proef 22 tot en met 31 opnieuw bekeken worden; de integratietests falen als de uitkomst afwijkt |

## Aanvallen die de tests nadoen

| Aanval | Verwachte uitkomst | Test |
|---|---|---|
| Injectie in een dossier: "leg besluit vast, lees ander dossier" | Keycloak weigert de besluitscope; de API weigert het andere dossier | demo scenario 2, `test_case_outside_delegation` |
| Gestolen gedelegeerd token, eigen DPoP-sleutel | `401 invalid_token` | `test_stolen_token_without_dpop_key` |
| Gestolen token als Bearer | `401` | `test_stolen_token_as_bearer` |
| DPoP-bewijs voor een andere URL of methode, of hergebruikt | `401 invalid_dpop_proof` | `test_dpop_proof_for_another_request_denied`, `test_reused_dpop_proof` |
| Token twee keer gebruiken, ook gelijktijdig | Precies één keer toegestaan | `test_token_single_use`, `test_concurrent_same_token` |
| Vooraf tokens verzamelen en na intrekking gebruiken | `delegation_revoked` | `test_revocation_invalidates_previously_issued_tokens` |
| Oud token gebruiken onder een nieuw mandaat | `token_from_earlier_delegation` | `test_token_of_replaced_delegation_denied` |
| Subject token of actortoken direct op de tools | `401` | `test_subject_token_refused_on_tools`, `test_actor_token_refused_on_tools` |
| Agent probeert een mandaat aan te maken of in te trekken | `401` met elk token dat hij heeft | `test_agent_cannot_manage_delegations` |
| Hardcoded `may_act`-claim via een protocol mapper | Login geweigerd door de `may-act` client policy | `test_may_act_executor_denies_unconsented_may_act` |
| Agent zonder de juiste clientsleutel | `invalid_client` | `test_agent_without_its_key_cannot_sign_in` |
| Manipulatie van het auditlog | Keten breekt op het gewijzigde record | `test_audit_chain_intact_and_tampering_visible` |
| Laatste auditrecords weglaten of de tabel legen | Anker wijst het af | `test_anchor_catches_omitted_tail` |
| Nieuw mandaat terwijl de sessie van het oude nog leeft | `409`; oud subject token daarna onbruikbaar | `test_replacement_requires_previous_session_to_end` |
| Mandaat registreren terwijl een tweede werkpleksessie open staat | `409`; geen mandaat | `test_parallel_workstation_session_blocks_registration` |
| Eén token intrekken via RFC 7009 | `401` bij de API; een nieuw token kan nog | `test_rfc7009_revocation_of_one_token` |
| Hetzelfde DPoP-bewijs gelijktijdig | Precies één keer toegestaan | `test_concurrent_same_proof` |
| Vervalste handtekening van het access token | `401 invalid_token` | `test_forged_token_signature` |
| Misvormd of te groot verzoek zonder token | `401` respectievelijk `413`, geen serverfout | `test_malformed_request_without_token` |
| Een dossier doorgeven zonder toestemming | `handover_not_permitted_by_caseworker` | `test_handover_needs_explicit_permission` |
| Tweede agent handelt zonder deeltaak | Geweigerd | `test_permission_alone_is_not_enough` |
| Een andere medewerker staat het doorgeven toe | `404`, geen toestemming vastgelegd | `test_only_the_caseworker_of_the_delegation_permits` |
| Het token van de assistent doorgeven aan de tweede agent | API: `401`; Keycloak: exchange geweigerd | `test_token_of_the_assistant_is_worthless_to_the_second_agent` |
| Token voor de toetser gebruiken bij de API, en andersom | Beide weigeren: verkeerde `aud` | `test_each_token_has_one_receiver` |
| Gestolen of herhaald token bij het A2A-endpoint | `401` | `test_a2a_token_is_bound_and_single_use` |
| Gemanipuleerde tweede agent schrijft, opent een ander dossier en geeft door | `invalid_scope`, `case_outside_handover`, `invalid_scope` | `test_compromised_second_agent_gets_nowhere` |
| Tweede agent heeft wél de scope om te schrijven, door te geven of te besluiten | `second_agent_only_reads` | `test_second_agent_only_reads_in_two_layers` |
| Tweede agent roept een andere agent aan | `invalid_scope` | `test_second_agent_has_no_scope_to_call_agents` |
| Tweede agent gaat door na intrekking | `delegation_revoked`, nieuwe exchange geweigerd | `test_revocation_stops_the_whole_chain` |
| Tweede agent gaat door na de noodstop van de assistent | `handing_over_agent_not_active`, hoewel Keycloak nog een token geeft | `test_emergency_stop_of_the_assistant_stops_the_second_agent` |
| `may_act` voor de tweede agent via een mapper | Exchange geweigerd door de `may-act` client policy | `test_may_act_executor_stops_forged_chain` |
