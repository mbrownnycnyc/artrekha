variable "fleet_dir" {
  description = "Absolute path to deploy/fleet (compose files, base-cell.nft, Tyk template)."
  type        = string
}

variable "generated_dir" {
  description = "Where Terraform writes env files and Tyk API definitions (contains secrets, mode 0600)."
  type        = string
}

variable "artex_src" {
  description = "Absolute path to the ARTEX source tree (build context for the ARTEX image)."
  type        = string
}

variable "docker_context" {
  description = "Docker context to deploy to. Must point at a LOCAL Linux engine: compose bind mounts resolve on this machine."
  type        = string
  default     = "default"
}

variable "shell" {
  description = "Interpreter for local-exec. PowerShell 7 works on Windows and Linux."
  type        = list(string)
  default     = ["pwsh", "-NoProfile", "-NonInteractive", "-Command"]
}

variable "cell_subnet_base" {
  description = "Cell network range in CIDR notation (e.g. 10.78.0.0/24). Three consecutive /24 subnets per cell: 10.78.N.0/24 (db), 10.79.N.0/24 (svc), 10.80.N.0/24 (wan)."
  type        = string
  default     = "10.78.0.0/24"

  validation {
    condition     = can(regex("^[0-9]{1,3}\\.[0-9]{1,3}\\.0\\.0/24$", var.cell_subnet_base))
    error_message = "cell_subnet_base must be CIDR notation, e.g. 10.78.0.0/24."
  }
}

variable "cell_macvlan_network" {
  description = "Optional external Docker macvlan network name for cells (empty = local bridge mode)."
  type        = string
  default     = ""
}

variable "cell_macvlan_subnet_prefix" {
  description = "IPv4 /24 prefix (first three octets, e.g. 203.0.113) for cell macvlan static IPs."
  type        = string
  default     = ""

  validation {
    condition     = var.cell_macvlan_subnet_prefix == "" || can(regex("^([0-9]{1,3}\\.){2}[0-9]{1,3}$", var.cell_macvlan_subnet_prefix))
    error_message = "cell_macvlan_subnet_prefix must be empty or three IPv4 octets (e.g. 203.0.113)."
  }
}

variable "cell_mgmt_cidr" {
  description = "Allowed management CIDR(s) on the cell's macvlan interface for ARTEX UI/API (:8787)."
  type        = string
  default     = ""
}

variable "cell_macvlan_dns" {
  description = "DNS resolver IP injected into the cell control plane when attached to macvlan."
  type        = string
  default     = "192.0.2.1"
}

variable "shared_vault_secrets_volume" {
  description = "Optional external RAM-only tmpfs Docker volume name holding LiteLLM upstream API keys from Vault Agent."
  type        = string
  default     = ""
}

variable "private_llm_api_key_file" {
  description = "Path inside the shared LiteLLM container to the tmpfs file holding PRIVATE_LLM_API_KEY."
  type        = string
  default     = "/vault/secrets/private_llm_api_key"
}

variable "llm_api_key_file" {
  description = "Path inside the shared LiteLLM container to the tmpfs file holding LLM_API_KEY (the model provider's key)."
  type        = string
  default     = "/vault/secrets/llm_api_key"
}

variable "shared" {
  description = "Shared-stack secrets and settings."
  sensitive   = true
  type = object({
    litellm_master_key  = string
    litellm_db_password = string
    tyk_gw_secret       = string
    tyk_redis_password  = string
    # bundled: Tyk runs in the shared stack. external: cells call tyk_gateway_ip:tyk_gateway_port,
    # fleet-tool pushes API definitions to tyk_admin_url, and Tyk reaches each cell's shim on
    # tyk_shim_host:(18900 + index). tyk_gw_secret is then that gateway's secret.
    tyk_mode         = optional(string, "bundled")
    tyk_admin_url    = optional(string, "")
    tyk_gateway_ip   = optional(string, "")
    tyk_gateway_port = optional(number, 8080)
    tyk_shim_host    = optional(string, "")
    # uid:gid the bundled gateway runs as: the owner of tyk-apps/ (0700, files 0600, they hold shim
    # tokens). Under cap_drop ALL, root cannot enter another user's 0700 directory.
    tyk_run_as = optional(string, "1000:1000")
    # LiteLLM upstream: provider endpoint, its API key, and the model behind each artex-* alias
    # (LiteLLM model strings, e.g. anthropic/claude-sonnet-5-5 or openai/gpt-5).
    llm_api_base      = string
    llm_api_key       = string
    llm_worker_model  = string
    llm_planner_model = string
    llm_fast_model    = string
    # bundled: SpiderFoot runs in the shared stack; external: spiderfoot_url points at an existing server.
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
  # Not marked sensitive: for_each cannot iterate a sensitive map. Secret fields only ever
  # reach local_sensitive_file contents, which Terraform redacts in plans.
  description = "One entry per ARTEX cell (engagement), keyed by cell ID."
  type = map(object({
    index                = number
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
    egress_mode     = optional(string, "direct")
    redirector_host = optional(string, "")
    ua_policy       = optional(string, "default")
    custom_ua       = optional(string, "")
    jitter_enabled  = optional(bool, false)
    jitter_min_ms   = optional(number, 0)
    jitter_max_ms   = optional(number, 0)
    # HexStrike AI MCP server: adds ~150 MCP functions covering ~90 offensive tools.
    hexstrike_enabled    = optional(bool, false)
    hexstrike_auth_token = optional(string, "")
    hexstrike_image      = optional(string, "ghcr.io/hexstrike/hexstrike-ai:latest")
  }))

  validation {
    condition     = alltrue([for k, c in var.cells : can(regex("^[a-z0-9][a-z0-9-]{1,30}$", k)) && c.index >= 1 && c.index <= 99])
    error_message = "Cell IDs must be 2-31 lowercase chars/digits/dashes and indexes 1-99."
  }
  validation {
    condition     = length(distinct([for c in values(var.cells) : c.index])) == length(var.cells)
    error_message = "Each cell needs its own index (it selects subnets and ports)."
  }
  validation {
    condition     = alltrue([for c in values(var.cells) : lower(c.operator) != lower(c.approver)])
    error_message = "Operator and approver must be different people."
  }
}
