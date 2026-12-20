variable "account_group" {
  description = "nonprod or production."
  type        = string

  validation {
    condition     = contains(["nonprod", "production"], var.account_group)
    error_message = "account_group must be nonprod or production."
  }
}

variable "aws_region" {
  description = "Region of the account's resources (used in KMS ViaService conditions)."
  type        = string
}

variable "state_bucket_name" {
  description = "State bucket name; default voiceai-<account_group>-tfstate-<account id> (globally unique)."
  type        = string
  default     = null
}

variable "github_owner" {
  description = "GitHub organisation/user owning the repositories, as it appears in the OIDC token subject: <name>@<id> when GitHub uses immutable subjects (gh api repos/<owner>/<repo>/actions/oidc/customization/sub shows sub_claim_prefix), otherwise the plain name."
  type        = string
}

variable "infrastructure_repository" {
  description = "Name of the infrastructure repository (whose workflows run Terraform), in the same form as github_owner."
  type        = string
}

variable "allow_pull_request_plans" {
  description = "Let pull-request workflows of the infrastructure repository assume the plan role (non-prod only)."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags for all resources."
  type        = map(string)
  default     = {}
}
