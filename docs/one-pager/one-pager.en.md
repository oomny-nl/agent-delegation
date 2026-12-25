---
pagetitle: "Identity for AI agents"
lang: en
---

# Identity for AI agents

**Delegated access, revocation and audit for an AI agent in government.**

## The problem

AI agents are getting access to case files, mailboxes and line-of-business systems. Often with
the user's own token, a shared API secret or a broadly privileged service account. A manipulated
agent can then do whatever that identity can. When human and agent share one identity, that
identity alone cannot tell you who acted.

## The approach

An agent is treated as seriously as an employee when it comes to identity:

- **Its own identity.** The agent is a client of its own, with a key instead of a shared secret.
  In the Entra variant: an agent identity with a sponsor, secretless through a managed identity.
- **Task-specific delegation.** The employee consents to one agent and one task. For every action the
  agent gets a token with only the rights for that one tool, valid for 60 seconds, usable once
  and bound to its key (OAuth 2.0 Token Exchange, DPoP).
- **Never more than the human.** The API only allows what the agent, the employee and the task
  all permit. An agent never records a formal decision.
- **Revocable.** The employee revokes delegated access and the next action fails, including with tokens
  fetched in advance. The administrator has a kill switch.
- **Audit trail.** Every decision the API makes about a tool call or delegation is recorded in a
  hash chain with a separate anchor: who, on whose behalf, which tool, which case, which token,
  and why. Refused token requests are in the Keycloak events.

## The evidence

A public repository with a working demo in one command (`make demo`). A LangGraph agent works
over MCP on the case API of a fictional municipality. In the second scenario the demo
simulates an agent that follows an instruction injected into a case file, and Keycloak refuses the token
for a decision, and the API refuses the case outside the delegated scope. A second agent can
read that one case only after the caseworker permits it.

83 integration tests against the real stack. A threat model against the OWASP Top 10 for Agentic
Applications 2026 and the OWASP Non-Human Identities Top 10, with the status and tests for each
risk. An honest section on what this does not solve.

Keycloak 26.8 (open source) and Microsoft Entra Agent ID side by side, with Terraform for Entra
(deployed to a lab tenant and measured end to end on 19 October 2026).

## About the author · Michael Owen Meijer

Identity and security since 2011, nearly eight years for the four largest Dutch municipalities:
federation, Entra ID, Keycloak as the successor to Azure AD B2C (API access in production since
October 2026) and the move from personal access tokens to managed identities. Since 2026 I have been
building AI agents with tool calling and MCP. That intersection is exactly where public
organizations are now: admitting agents without losing control over access.

[Source code](https://github.com/oomny-nl/agent-delegation) · [Website](https://www.oomny.nl)
· [Contact](mailto:michael@oomny.nl)
