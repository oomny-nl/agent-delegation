output "blueprint_app_id" {
  description = "client_id of the blueprint (step 2 of the agent OBO flow)."
  value       = msgraph_resource.blueprint.output.app_id
}

output "blueprint_scope" {
  description = "Scope the workstation uses to request the caseworker's token (Tc) for step 3."
  value       = "api://${msgraph_resource.blueprint.output.app_id}/access_agent"
}

output "agent_identity_id" {
  description = "client_id of the agent identity (fmi_path in step 2, client_id in step 3)."
  # The msgraph provider returned no appId for the agent identity, which left this output empty
  # (measured on 19 October 2026). For an agent identity appId equals the object id.
  value = msgraph_resource.agent.id
}

output "managed_identity_client_id" {
  description = "client_id of the managed identity that authenticates the blueprint (step 1)."
  value       = azapi_resource.identiteit.output.client_id
}

output "dossier_api_app_id" {
  description = "Audience (aud) of the tokens for the case API."
  value       = msgraph_resource.dossier_api.output.app_id
}

output "dossier_api_scope_lezen" {
  description = "Example of a scope for step 3; notitie.schrijven works the same way."
  value       = "api://${msgraph_resource.dossier_api.output.app_id}/dossier.lezen"
}
