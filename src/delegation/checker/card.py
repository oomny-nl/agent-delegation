"""Agent Card van de beleidstoetser (A2A 1.0) en de afspraken die beide agents delen."""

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
# A2A 1.0 §7.6 laat een credential in het bericht alleen toe na een afspraak, zoals een extensie,
# en raadt aan het te binden aan de agent die het gebruikt. Dit subject token is van de medewerker
# en heeft `aud` en `may_act` van de beleidstoetser: alleen hij kan het bij Keycloak inwisselen.
SUBJECT_TOKEN_EXTENSION = "https://github.com/oomny-nl/agent-delegation#subject-token"  # noqa: S105


def agent_card(cfg: Settings) -> AgentCard:
    """De Agent Card: één skill, één endpoint, en alleen `Authorization: DPoP`."""
    return AgentCard(
        name="Beleidstoetser gemeente Lindevoort (fictief)",
        description="Leest één dossier en noemt de stukken die volgens het beleid ontbreken.",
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
                name="Beleidstoets",
                description="Vergelijkt de stukken in een dossier met de (fictieve) beleidsregel.",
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
