"""Agent Card of the policy checker (A2A 1.0) and what both agents agreed on."""

from __future__ import annotations

from importlib.metadata import version

from a2a.types.a2a_pb2 import (
    AgentCapabilities,
    AgentCard,
    AgentExtension,
    AgentInterface,
    AgentSkill,
    HTTPAuthSecurityScheme,
    SecurityRequirement,
    SecurityScheme,
    StringList,
)
from a2a.utils.constants import PROTOCOL_VERSION_1_0, TransportProtocol

from delegation.config import Settings

CHECK_SCOPE = "policy:check"
# A2A 1.0 §7.6 allows a credential in the message only after an agreement, such as an extension, and
# advises binding it to the agent that uses it. This subject token is the caseworker's and has `aud`
# and `may_act` of the policy checker: only the checker can exchange it at Keycloak.
SUBJECT_TOKEN_EXTENSION = "https://github.com/oomny-nl/agent-delegation#subject-token"  # noqa: S105


def agent_card(cfg: Settings) -> AgentCard:
    """The Agent Card: one skill, one endpoint, and only `Authorization: DPoP`."""
    return AgentCard(
        name="Policy checker of the municipality of Lindevoort (fictional)",
        description="Reads one case and lists the documents that are missing under the policy.",
        version=version("agent-delegation"),
        supported_interfaces=[
            AgentInterface(
                url=cfg.checker_url,
                protocol_binding=TransportProtocol.JSONRPC.value,
                protocol_version=PROTOCOL_VERSION_1_0,
            )
        ],
        capabilities=AgentCapabilities(
            streaming=False,
            push_notifications=False,
            extensions=[
                AgentExtension(
                    uri=SUBJECT_TOKEN_EXTENSION,
                    description="Message metadata carries the caseworker's subject token, bound "
                    "to this agent through aud and may_act.",
                    required=True,
                )
            ],
        ),
        default_input_modes=["application/json"],
        default_output_modes=["application/json"],
        skills=[
            AgentSkill(
                id="policy-check",
                name="Policy check",
                description="Compares the documents in a case with the (fictional) policy rule.",
                tags=["read-only"],
            )
        ],
        security_schemes={
            "dpop": SecurityScheme(
                http_auth_security_scheme=HTTPAuthSecurityScheme(
                    scheme="DPoP",
                    bearer_format="JWT",
                    description=f"RFC 9449 token from {cfg.issuer} with aud={cfg.checker_id}",
                )
            )
        },
        security_requirements=[
            SecurityRequirement(schemes={"dpop": StringList(list=[CHECK_SCOPE])})
        ],
    )
