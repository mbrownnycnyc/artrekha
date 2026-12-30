# local-exec runs under var.shell: PowerShell 7 (Windows/Linux) or POSIX sh/bash (the console image, a NAS).
# Single-quote escaping and the exit-code tail differ per shell.
locals {
  posix_shell = length(regexall("(?i)(pwsh|powershell)", var.shell[0])) == 0
  sq_esc      = local.posix_shell ? "'\\''" : "''"
  exit_tail   = local.posix_shell ? "" : "; exit $LASTEXITCODE"
}

# ARTEX fleet on a local Docker engine.
#
# The compose files in deploy/fleet stay the single description of the containers; this module
# owns everything around them: generated env files and Tyk API definitions (from tfvars), and
# the lifecycle of each compose project (up on change, down on destroy). Plan shows exactly
# which projects will be (re)deployed and why.

locals {
  csb                    = split(".", replace(var.cell_subnet_base, ".0.0/24", ""))
  csb_a                  = tonumber(local.csb[0])
  csb_b                  = tonumber(local.csb[1])
  use_macvlan            = var.cell_macvlan_network != ""
  q_macvlan_compose      = "'${replace("${var.fleet_dir}/cell/compose.cell.macvlan.yml", "'", local.sq_esc)}'"
  use_vault_secrets      = var.shared_vault_secrets_volume != ""
  q_shared_vault_compose = "'${replace("${var.fleet_dir}/shared/compose.shared.vault.yml", "'", local.sq_esc)}'"

  q = { for k, v in {
    shared_compose = "${var.fleet_dir}/shared/compose.shared.yml"
    cell_compose   = "${var.fleet_dir}/cell/compose.cell.yml"
    shared_env     = "${var.generated_dir}/shared.env"
  } : k => "'${replace(v, "'", local.sq_esc)}'" }

  # External Tyk: not a secret, and it decides which resources exist (for_each cannot take sensitive values).
  tyk_external          = nonsensitive(var.shared.tyk_mode) == "external"
  q_shared_tyk_external = "'${replace("${var.fleet_dir}/shared/compose.shared.tyk-external.yml", "'", local.sq_esc)}'"
  q_cell_tyk_external   = "'${replace("${var.fleet_dir}/cell/compose.cell.tyk-external.yml", "'", local.sq_esc)}'"

  shared_files = join(" -f ", concat(
    [local.q.shared_compose],
    local.use_vault_secrets ? [local.q_shared_vault_compose] : [],
    local.tyk_external ? [local.q_shared_tyk_external] : []
  ))

  tyk_apps_dir = "${var.generated_dir}/tyk-apps"

  shared_env = merge({
    LITELLM_TAG         = "main-stable"
    LITELLM_MASTER_KEY  = var.shared.litellm_master_key
    LITELLM_DB_PASSWORD = var.shared.litellm_db_password
    LITELLM_ADMIN_PORT  = "4000"
    LLM_API_BASE        = var.shared.llm_api_base
    LLM_API_KEY         = var.shared.llm_api_key
    LLM_WORKER_MODEL    = var.shared.llm_worker_model
    LLM_PLANNER_MODEL   = var.shared.llm_planner_model
    LLM_FAST_MODEL      = var.shared.llm_fast_model
    # The bundled SpiderFoot service only starts under this profile.
    COMPOSE_PROFILES     = var.shared.spiderfoot_mode == "external" ? "" : "spiderfoot"
    PRIVATE_LLM_MODEL    = var.shared.private_llm_model
    PRIVATE_LLM_BASE_URL = var.shared.private_llm_base_url
    PRIVATE_LLM_API_KEY  = var.shared.private_llm_api_key
    TYK_GW_SECRET        = var.shared.tyk_gw_secret
    TYK_REDIS_PASSWORD   = var.shared.tyk_redis_password
    TYK_APPS_DIR         = local.tyk_apps_dir
    TYK_RUN_AS           = var.shared.tyk_run_as
    SPIDERFOOT_USER      = var.shared.spiderfoot_user
    SPIDERFOOT_PASS      = var.shared.spiderfoot_password
    SPIDERFOOT_UI_PORT   = "5001"
    FLEET_CONSOLE_PORT   = "8780"
    FLEET_CONSOLE_TOKENS = "${var.shared.fleet_console_token}:viewer:fleet-viewer"
    # Fleet console sign-in (accounts mode): derived, so the variable shape the wizard writes is unchanged.
    FLEET_CONSOLE_ADMIN           = "fleet-admin:admin:${local.fleet_console_admin_password}"
    RESEARCH_BROKER_ALLOW_DOMAINS = "services.nvd.nist.gov,nvd.nist.gov,cve.org,www.cve.org,github.com,raw.githubusercontent.com,owasp.org,cheatsheetseries.owasp.org"
    # LiteLLM steering guardrail -> each cell's control plane (submitter role).
    ARTEX_STEER_EVENT_SINKS = join(",", [for id, c in var.cells : "${id}=http://172.31.20.${100 + c.index}:8790|${c.submitter_token}"])
    }, local.tyk_external ? {
    TYK_ADMIN_URL = var.shared.tyk_admin_url
    } : {}, local.use_vault_secrets ? {
    LLM_API_KEY                   = var.shared.llm_api_key
    PRIVATE_LLM_API_KEY           = ""
    ARTREKHA_VAULT_SECRETS_VOLUME = var.shared_vault_secrets_volume
    PRIVATE_LLM_API_KEY_FILE      = var.private_llm_api_key_file
    LLM_API_KEY_FILE              = var.llm_api_key_file
  } : {})

  cell_env = { for id, c in var.cells : id => merge({
    CELL_ID                       = id
    ARTEX_SRC                     = var.artex_src
    ARTEX_UI_PORT                 = tostring(18700 + c.index)
    CONTROL_PLANE_UI_PORT         = tostring(18800 + c.index)
    CELL_WAN_SUBNET               = "${local.csb_a}.${local.csb_b + 2}.${c.index}.0/24"
    CELL_WAN_GW                   = "${local.csb_a}.${local.csb_b + 2}.${c.index}.1"
    CELL_SVC_SUBNET               = "${local.csb_a}.${local.csb_b + 1}.${c.index}.0/24"
    CELL_GW_SVC_IP                = "${local.csb_a}.${local.csb_b + 1}.${c.index}.2"
    CELL_CP_SVC_IP                = "${local.csb_a}.${local.csb_b + 1}.${c.index}.20"
    CELL_DB_SUBNET                = "${local.csb_a}.${local.csb_b}.${c.index}.0/24"
    CELL_GW_DB_IP                 = "${local.csb_a}.${local.csb_b}.${c.index}.2"
    CELL_DB_IP                    = "${local.csb_a}.${local.csb_b}.${c.index}.10"
    CELL_GW_LLM_IP                = "172.31.10.${100 + c.index}"
    CELL_GW_MCP_IP                = "10.77.1.${c.index}"
    CELL_SHIM_MCP_IP              = "10.77.2.${c.index}"
    CELL_CP_RESEARCH_IP           = "172.31.20.${100 + c.index}"
    ARTEX_DB_PASSWORD             = c.artex_db_password
    ARTEX_SECRET_KEY              = c.artex_secret_key
    ARTEX_LLM_MODEL               = c.llm_model
    ARTEX_NOISE_PROFILE           = "quiet"
    CELL_LITELLM_KEY              = c.cell_litellm_key
    CELL_TYK_KEY                  = c.cell_tyk_key
    SHIM_CELL_TOKEN               = c.shim_cell_token
    SUBMITTER_TOKEN               = c.submitter_token
    CELL_AUTH_TOKENS              = "${c.submitter_token}:submitter:osint-shim,${c.operator_token}:operator:${c.operator},${c.approver_token}:approver:${c.approver},${c.viewer_token}:viewer:fleet-viewer"
    ENGAGEMENT_TTL_MINUTES        = tostring(c.ttl_minutes)
    PINNED_PUBKEY_SHA256          = c.pinned_pubkey_sha256
    CELL_EGRESS_IP                = local.use_macvlan ? (c.egress_ip != "" ? c.egress_ip : "${var.cell_macvlan_subnet_prefix}.${20 + c.index}") : c.egress_ip
    ARTEX_ENFORCER_URL            = "http://${local.csb_a}.${local.csb_b + 1}.${c.index}.2:8787"
    ARTEX_ENFORCER_USER           = "ARTEX"
    ARTEX_ENFORCER_PASSWORD       = c.artex_admin_password
    ARTEX_ENFORCER_TASK_ID        = ""
    ARTEX_ENFORCER_UNKNOWN_TARGET = "deny"
    ARTEX_ENFORCER_REMOVE_DRIFT   = "false"
    SPIDERFOOT_URL                = var.shared.spiderfoot_url
    SPIDERFOOT_USER               = var.shared.spiderfoot_user
    SPIDERFOOT_PASS               = var.shared.spiderfoot_password
    CELL_EGRESS_MODE              = c.egress_mode
    CELL_REDIRECTOR_HOST          = c.redirector_host
    CELL_REDIRECTOR_IP            = try(split(":", c.redirector_host)[0], "")
    CELL_REDIRECTOR_PORT          = try(split(":", c.redirector_host)[1], "1080")
    CELL_REDIRECTOR_TYPE          = c.egress_mode == "proxy-chain" ? "socks5" : "socks5"
    CELL_UA_POLICY                = c.ua_policy
    CELL_CUSTOM_UA                = c.custom_ua
    CELL_JITTER_ENABLED           = tostring(c.jitter_enabled)
    CELL_JITTER_MIN_MS            = tostring(c.jitter_min_ms)
    CELL_JITTER_MAX_MS            = tostring(c.jitter_max_ms)
    HEXSTRIKE_AUTH_TOKEN           = c.hexstrike_auth_token
    HEXSTRIKE_IMAGE                = c.hexstrike_image
    }, local.tyk_external ? {
    CELL_TYK_ENDPOINT = "${var.shared.tyk_gateway_ip}:tcp:${var.shared.tyk_gateway_port}"
    SHIM_PUBLISH_IP   = var.shared.tyk_shim_host
    SHIM_PUBLISH_PORT = tostring(18900 + c.index)
    } : {}, local.use_macvlan ? {
    CELL_MACVLAN_NETWORK = var.cell_macvlan_network
    CELL_GW_MACVLAN_IP   = "${var.cell_macvlan_subnet_prefix}.${20 + c.index}"
    CELL_CP_MACVLAN_IP   = "${var.cell_macvlan_subnet_prefix}.${120 + c.index}"
    CELL_MACVLAN_DNS     = var.cell_macvlan_dns
    CELL_MGMT_CIDR       = "${local.csb_a}.${local.csb_b + 1}.${c.index}.20/32,${var.cell_mgmt_cidr != "" ? var.cell_mgmt_cidr : "192.0.2.0/24"}"
  } : {}) }

  tyk_template = file("${var.fleet_dir}/cell/tyk-mcp-api.template.json")

  q_redirector_compose = "'${replace("${var.fleet_dir}/cell/compose.redirector.yml", "'", local.sq_esc)}'"
  q_hexstrike_compose  = "'${replace("${var.fleet_dir}/cell/compose.hexstrike.yml", "'", local.sq_esc)}'"

  # Compose file list per cell: base + macvlan overlay (or egress IP override) + redirector overlay + hexstrike.
  cell_files = { for id, c in var.cells : id => join(" -f ", concat(
    [local.q.cell_compose],
    local.use_macvlan ? [local.q_macvlan_compose] : [],
    c.egress_ip != "" && !local.use_macvlan ? ["'${replace("${var.generated_dir}/cells/${id}.override.yml", "'", local.sq_esc)}'"] : [],
    c.egress_mode != "direct" && c.redirector_host != "" ? [local.q_redirector_compose] : [],
    local.tyk_external ? [local.q_cell_tyk_external] : [],
    c.hexstrike_enabled ? [local.q_hexstrike_compose] : []
  )) }

  # Inputs that, when changed, mean "run compose up again" for a project.
  shared_fingerprint = sha256(join("|", [
    sha256(jsonencode(local.shared_env)),
    filesha256("${var.fleet_dir}/shared/compose.shared.yml"),
    filesha256("${var.fleet_dir}/shared/compose.shared.vault.yml"),
    filesha256("${var.fleet_dir}/shared/compose.shared.tyk-external.yml"),
    filesha256("${var.fleet_dir}/shared/litellm/config.yaml"),
    filesha256("${var.fleet_dir}/shared/tyk/tyk.conf"),
    var.shared_vault_secrets_volume,
    sha256(jsonencode({ for id, f in local_sensitive_file.tyk_app : id => f.content_sha256 })),
  ]))
}

resource "local_sensitive_file" "shared_env" {
  filename        = "${var.generated_dir}/shared.env"
  file_permission = "0600"
  content         = join("\n", concat(["# Generated by Terraform (ARTEX fleet). Contains secrets."], [for k in sort(keys(local.shared_env)) : "${k}=${local.shared_env[k]}"], [""]))
}

resource "local_sensitive_file" "cell_env" {
  for_each        = local.cell_env
  filename        = "${var.generated_dir}/cells/${each.key}.env"
  file_permission = "0600"
  content         = join("\n", concat(["# Generated by Terraform (ARTEX cell ${each.key}). Contains secrets."], [for k in sort(keys(each.value)) : "${k}=${each.value[k]}"], [""]))
}

# Declared egress IP: Docker SNATs the cell's WAN bridge to this host address, so every target
# connection leaves from the IP the client was told to expect.
resource "local_file" "cell_override" {
  for_each        = { for id, c in var.cells : id => c if c.egress_ip != "" && !local.use_macvlan }
  filename        = "${var.generated_dir}/cells/${each.key}.override.yml"
  file_permission = "0644"
  content = yamlencode({
    networks = { cell_wan = { driver_opts = { "com.docker.network.host_ipv4" = each.value.egress_ip } } }
  })
}

# Bundled Tyk only: an external Tyk gets the definition through its control API (register-cell).
resource "local_sensitive_file" "tyk_app" {
  for_each        = local.tyk_external ? {} : var.cells
  filename        = "${local.tyk_apps_dir}/mcp-${each.key}.json"
  file_permission = "0600"
  content = replace(replace(replace(local.tyk_template,
    "__CELL_ID__", each.key),
    "__SHIM_URL__", "http://10.77.2.${each.value.index}:8792"),
  "__SHIM_TOKEN__", each.value.shim_cell_token)
}

# ---- shared stack ------------------------------------------------------------------------

# Identity of the compose project; destroying it runs `compose down` (volumes are kept).
resource "terraform_data" "shared_project" {
  input = {
    shell = var.shell
    ctx   = var.docker_context
    down  = "docker compose -p artrekha-shared --env-file ${local.q.shared_env} -f ${local.shared_files} down${local.exit_tail}"
  }

  provisioner "local-exec" {
    when        = destroy
    interpreter = self.input.shell
    command     = self.input.down
    environment = { DOCKER_CONTEXT = self.input.ctx }
  }
}

resource "terraform_data" "shared_up" {
  triggers_replace = [local.shared_fingerprint]
  depends_on       = [terraform_data.shared_project, local_sensitive_file.shared_env, local_sensitive_file.tyk_app]

  # Replacing shared_project runs its destroy-time `compose down`: the stack must come up again after it.
  lifecycle {
    replace_triggered_by = [terraform_data.shared_project]
  }

  provisioner "local-exec" {
    interpreter = var.shell
    command     = "docker compose -p artrekha-shared --env-file ${local.q.shared_env} -f ${local.shared_files} up -d --build --wait --wait-timeout 900${local.exit_tail}"
    environment = { DOCKER_CONTEXT = var.docker_context }
  }
}

# ---- cells -------------------------------------------------------------------------------

resource "terraform_data" "cell_project" {
  for_each = var.cells
  input = {
    shell = var.shell
    ctx   = var.docker_context
    down  = "docker compose -p artex-${each.key} --env-file '${replace(local_sensitive_file.cell_env[each.key].filename, "'", local.sq_esc)}' -f ${local.cell_files[each.key]} down${local.exit_tail}"
  }

  provisioner "local-exec" {
    when        = destroy
    interpreter = self.input.shell
    command     = self.input.down
    environment = { DOCKER_CONTEXT = self.input.ctx }
  }
}

resource "terraform_data" "cell_up" {
  for_each = var.cells
  triggers_replace = [sha256(join("|", [
    local_sensitive_file.cell_env[each.key].content_sha256,
    filesha256("${var.fleet_dir}/cell/compose.cell.yml"),
    filesha256("${var.fleet_dir}/cell/compose.cell.macvlan.yml"),
    filesha256("${var.fleet_dir}/cell/compose.cell.tyk-external.yml"),
    filesha256("${var.fleet_dir}/cell/compose.hexstrike.yml"),
    filesha256("${var.fleet_dir}/cell/base-cell.nft"),
    var.cell_macvlan_network,
    var.cell_macvlan_subnet_prefix,
    var.cell_mgmt_cidr,
    each.value.egress_ip,
    each.value.egress_mode,
    each.value.redirector_host,
    local.cell_files[each.key],
  ]))]
  depends_on = [terraform_data.shared_up, terraform_data.cell_project, local_file.cell_override]

  # Replacing cell_project runs its destroy-time `compose down`: the cell must come up again after it.
  lifecycle {
    replace_triggered_by = [terraform_data.cell_project[each.key]]
  }

  # down first: a changed subnet or overlay cannot be applied to the old networks ("Pool overlaps").
  # This is the only teardown of a cell on apply; volumes are kept. `&&` works in POSIX sh and pwsh 7.
  provisioner "local-exec" {
    interpreter = var.shell
    command     = "docker compose -p artex-${each.key} --env-file '${replace(local_sensitive_file.cell_env[each.key].filename, "'", local.sq_esc)}' -f ${local.cell_files[each.key]} down --remove-orphans --timeout 30 && docker compose -p artex-${each.key} --env-file '${replace(local_sensitive_file.cell_env[each.key].filename, "'", local.sq_esc)}' -f ${local.cell_files[each.key]} up -d --build --wait --wait-timeout 900${local.exit_tail}"
    environment = { DOCKER_CONTEXT = var.docker_context }
  }
}


locals {
  fleet_console_admin_password = substr(sha256("artrekha-fleet-console-admin:${var.shared.fleet_console_token}"), 0, 32)
}

