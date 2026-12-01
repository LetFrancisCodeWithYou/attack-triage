variable "region" {
  description = "AWS region"
  type        = string
  default     = "eu-west-2" # London
}

variable "image" {
  description = "Container image. The public GHCR image is published by CI on every push to main."
  type        = string
  default     = "ghcr.io/letfranciscodewithyou/attack-triage:latest"
}

variable "allowed_cidr" {
  description = "Who may call the API, e.g. \"203.0.113.7/32\" (your IP). Avoid 0.0.0.0/0 when an API key is set."
  type        = string
}

variable "anthropic_api_key" {
  description = "Optional. Without it the service runs retrieval-only (bm25) mode."
  type        = string
  default     = ""
  sensitive   = true
}

variable "model" {
  type    = string
  default = "claude-opus-5-5"
}

variable "effort" {
  type    = string
  default = "medium"
}
