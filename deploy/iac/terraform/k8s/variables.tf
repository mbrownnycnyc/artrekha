variable "chart_dir" {
  description = "Absolute path to deploy/helm/artex-fleet."
  type        = string
}

variable "kubeconfig_path" {
  description = "Kubeconfig file (empty: provider default, i.e. KUBECONFIG or ~/.kube/config)."
  type        = string
  default     = ""
}

variable "kube_context" {
  description = "Kubeconfig context (empty: current context)."
  type        = string
  default     = ""
}

variable "storage_class" {
  description = "StorageClass for PVCs (empty: cluster default)."
  type        = string
  default     = ""
}

variable "images" {
  description = "Fleet images, already pushed to a registry the cluster can pull from."
  type = object({
    control_plane  = string
    egress_gateway = string
    scoped_dns     = string
    spiderfoot     = string
    artex          = string
  })
}

variable "fixed_ips" {
  description = "Fixed ClusterIPs for LiteLLM and the Tyk MCP gateway (inside the service CIDR)."
  type = object({
    litellm = string
    tyk     = string
  })
}

variable "shared" {
  description = "Shared-stack secrets and settings."
  sensitive   = true
  type = object({
    litellm_master_key  = string
    litellm_db_password = string
    tyk_gw_secret       = string
    tyk_redis_password  = string
    # LiteLLM upstream: provider endpoint, its API key, and the model behind each artex-* alias.
    llm_api_base      = string
    llm_api_key       = string
    llm_worker_model  = string
    llm_planner_model = string
    llm_fast_model    = string
    # bundled: SpiderFoot runs in the shared namespace; external: spiderfoot_url points at an existing server.
    spiderfoot_mode     = string
    spiderfoot_url      = string
    spiderfoot_user     = string
    spiderfoot_password = string
    fleet_console_token = string
    # Optional private model behind the artex-private alias (empty = not configured).
    private_llm_model    = string
    private_llm_base_url = string
    private_llm_api_key  = string
  })
}

variable "cells" {
  # Not marked sensitive (for_each cannot iterate a sensitive map); secret fields only reach
  # helm_release values, which the helm provider treats as sensitive.
  description = "One entry per ARTEX cell, keyed by cell ID."
  type = map(object({
    index                = number
    db_ip                = string
    operator             = string
    approver             = string
    ttl_minutes          = number
    llm_model            = string
    pinned_pubkey_sha256 = string
    artex_db_password    = string
    artex_secret_key     = string
    artex_admin_password = string
    cell_litellm_key     = string
    cell_tyk_key         = string
    shim_cell_token      = string
    submitter_token      = string
    operator_token       = string
    approver_token       = string
    viewer_token         = string
    # Declared source IP the cell's target traffic must leave from (empty = host default).
    egress_ip = string
    # OPSEC T9/T10: attribution hiding and defender evasion at the ARTREKHA level.
    egress_mode      = optional(string, "direct")
    redirector_host  = optional(string, "")
    ua_policy        = optional(string, "default")
    custom_ua        = optional(string, "")
    jitter_enabled   = optional(bool, false)
    jitter_min_ms    = optional(number, 0)
    jitter_max_ms    = optional(number, 0)
    # HexStrike AI MCP server: adds ~150 MCP functions covering ~90 offensive tools.
    hexstrike_enabled    = optional(bool, false)
    hexstrike_auth_token = optional(string, "")
    hexstrike_image      = optional(string, "ghcr.io/hexstrike/hexstrike-ai:latest")
  }))

  validation {
    condition     = alltrue([for k, c in var.cells : can(regex("^[a-z0-9][a-z0-9-]{1,30}$", k))])
    error_message = "Cell IDs must be 2-31 lowercase chars/digits/dashes."
  }
  validation {
    condition     = alltrue([for c in values(var.cells) : lower(c.operator) != lower(c.approver)])
    error_message = "Operator and approver must be different people."
  }
}
