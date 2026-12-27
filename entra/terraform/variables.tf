variable "tenant_id" {
  description = "Entra tenant that holds the agent and the case API."
  type        = string
}

variable "subscription_id" {
  description = "Azure subscription for the resource group and the managed identity."
  type        = string
}

variable "locatie" {
  description = "Azure region; defaults to West Europe (the Netherlands)."
  type        = string
  default     = "westeurope"
}

variable "sponsor_object_id" {
  description = "Object id of the sponsor: the user who is accountable for the agent."
  type        = string
  validation {
    condition     = can(regex("^[0-9a-fA-F-]{36}$", var.sponsor_object_id))
    error_message = "sponsor_object_id must be the object id (GUID) of a user."
  }
}

variable "eigenaar_object_id" {
  description = "Object id of the user who becomes owner and may manage the blueprint."
  type        = string
  validation {
    condition     = can(regex("^[0-9a-fA-F-]{36}$", var.eigenaar_object_id))
    error_message = "eigenaar_object_id must be the object id (GUID) of a user."
  }
}

variable "naam" {
  description = "Base name for all objects."
  type        = string
  default     = "lindevoort-dossierassistent"
}
