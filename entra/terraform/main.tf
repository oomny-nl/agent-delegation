# Entra Agent ID variant of the case assistant.
#
# CI runs `terraform fmt -check` and `terraform validate`. Deployed once to a lab tenant on
# 19 October 2026, measured end to end and removed with `terraform destroy`; route, permissions and
# outcome are in the README under "Keycloak and Entra side by side".
# The Graph endpoints follow learn.microsoft.com/entra/agent-id and the Graph v1.0 reference
# (consulted on 18 October 2026).
#
# Structure, the same as in the Keycloak variant:
# - the agent has its own identity (agent identity from a blueprint, with a sponsor and an owner);
# - no secret: the blueprint authenticates with a user-assigned managed identity as federated
#   identity credential;
# - the case API publishes delegated scopes; `besluit.nemen` (record a decision) exists for
#   caseworkers but is never granted to the agent.

locals {
  graph = "https://graph.microsoft.com/v1.0"
}

resource "azapi_resource" "groep" {
  type      = "Microsoft.Resources/resourceGroups@2024-03-01"
  parent_id = "/subscriptions/${var.subscription_id}"
  name      = "rg-${var.naam}"
  location  = var.locatie
}

resource "azapi_resource" "identiteit" {
  type      = "Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30"
  parent_id = azapi_resource.groep.id
  name      = "id-${var.naam}"
  location  = var.locatie
  response_export_values = {
    principal_id = "properties.principalId"
    client_id    = "properties.clientId"
  }
}

# The protected case API with delegated scopes.
resource "random_uuid" "scope" {
  for_each = toset(["dossier.lezen", "notitie.schrijven", "besluit.nemen"])
}

resource "msgraph_resource" "dossier_api" {
  url = "applications"
  body = {
    displayName    = "Dossier-API ${var.naam}"
    signInAudience = "AzureADMyOrg"
    api = {
      requestedAccessTokenVersion = 2
      oauth2PermissionScopes = [
        for scope, id in random_uuid.scope : {
          id                      = id.result
          value                   = scope
          type                    = "User"
          isEnabled               = true
          adminConsentDisplayName = scope
          adminConsentDescription = "Gedelegeerde toegang: ${scope}"
        }
      ]
    }
    # Without these optional claims Entra puts no facet claims in the agent's token, and the API
    # cannot tell an agent token from a plain user token.
    optionalClaims = {
      accessToken = [
        { name = "xms_act_fct" },
        { name = "xms_sub_fct" },
        { name = "idtyp", additionalProperties = ["include_user_token"] },
      ]
    }
  }
  response_export_values = {
    app_id = "appId"
  }
  # Graph stores the scopes in reverse order and keeps that order, also after a PATCH (measured on
  # 19 October 2026). Without this rule every plan shows a change. Changing scopes therefore
  # requires `terraform apply -replace=msgraph_resource.dossier_api`.
  lifecycle {
    ignore_changes = [body.api.oauth2PermissionScopes]
  }
}

resource "msgraph_update_resource" "dossier_api_uri" {
  url = "applications/${msgraph_resource.dossier_api.id}"
  body = {
    identifierUris = ["api://${msgraph_resource.dossier_api.output.app_id}"]
  }
}

resource "msgraph_resource" "dossier_api_principal" {
  url = "servicePrincipals"
  body = {
    appId = msgraph_resource.dossier_api.output.app_id
  }
}

# Blueprint: the template agent identities are created from, with a sponsor and an owner.
resource "msgraph_resource" "blueprint" {
  url = "applications/microsoft.graph.agentIdentityBlueprint"
  body = {
    displayName           = "Blueprint ${var.naam}"
    "sponsors@odata.bind" = ["${local.graph}/users/${var.sponsor_object_id}"]
    "owners@odata.bind"   = ["${local.graph}/users/${var.eigenaar_object_id}"]
  }
  response_export_values = {
    app_id = "appId"
  }
}

# The workstation requests a token for the caseworker with the blueprint as audience (Tc); the agent
# exchanges it in step 3. For that the blueprint publishes an identifier URI and a scope.
resource "random_uuid" "toegang_agent" {}

resource "msgraph_update_resource" "blueprint_api" {
  url = "applications/${msgraph_resource.blueprint.id}"
  body = {
    identifierUris = ["api://${msgraph_resource.blueprint.output.app_id}"]
    api = {
      oauth2PermissionScopes = [
        {
          id                      = random_uuid.toegang_agent.result
          value                   = "access_agent"
          type                    = "User"
          isEnabled               = true
          adminConsentDisplayName = "Toegang tot de dossierassistent"
          adminConsentDescription = "De werkplek mag de agent aanroepen namens de aangemelde medewerker."
        }
      ]
    }
  }
}

# No secret: the managed identity is the only credential of the blueprint.
resource "msgraph_resource" "blueprint_fic" {
  url = "applications/${msgraph_resource.blueprint.id}/federatedIdentityCredentials"
  body = {
    name      = "managed-identity"
    issuer    = "https://login.microsoftonline.com/${var.tenant_id}/v2.0"
    subject   = azapi_resource.identiteit.output.principal_id
    audiences = ["api://AzureADTokenExchange"]
  }
}

resource "msgraph_resource" "blueprint_principal" {
  url = "servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal"
  body = {
    appId = msgraph_resource.blueprint.output.app_id
  }
}

# The agent itself: one identity per agent, with the same sponsor.
resource "msgraph_resource" "agent" {
  url = "servicePrincipals/microsoft.graph.agentIdentity"
  body = {
    displayName              = "Dossierassistent ${var.naam}"
    agentIdentityBlueprintId = msgraph_resource.blueprint.output.app_id
    "sponsors@odata.bind"    = ["${local.graph}/users/${var.sponsor_object_id}"]
  }
  depends_on = [msgraph_resource.blueprint_principal]
}

# Admin consent for exactly two scopes. `besluit.nemen` is left out on purpose.
resource "msgraph_resource" "toestemming" {
  url = "oauth2PermissionGrants"
  body = {
    clientId    = msgraph_resource.agent.id
    consentType = "AllPrincipals"
    resourceId  = msgraph_resource.dossier_api_principal.id
    scope       = "dossier.lezen notitie.schrijven"
  }
}
