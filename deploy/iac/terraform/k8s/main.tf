# ARTEX fleet on Kubernetes: one shared namespace plus one namespace per cell, each a release
# of deploy/helm/artex-fleet. Requirements checked by the wizard's preflight: Kubernetes 1.29+
# (native sidecars), nodes with nftables, and kube-proxy (iptables/ipvs) service routing for
# cell namespaces (see README: Cilium socket-LB rewrites ClusterIPs before nftables sees them).

locals {
  shared_ns = "artrekha-shared"
  common_values = {
    sharedNamespace = local.shared_ns
    storageClass    = var.storage_class
    fixedIps        = var.fixed_ips
    images = {
      controlPlane  = var.images.control_plane
      egressGateway = var.images.egress_gateway
      scopedDns     = var.images.scoped_dns
      spiderfoot    = var.images.spiderfoot
      artex         = var.images.artex
    }
  }
}

resource "kubernetes_namespace_v1" "shared" {
  metadata {
    name = local.shared_ns
    labels = {
      "app.kubernetes.io/part-of"          = "artrekha"
      "pod-security.kubernetes.io/enforce" = "baseline"
    }
  }
}

resource "kubernetes_namespace_v1" "cell" {
  for_each = var.cells
  metadata {
    name = "artex-${each.key}"
    labels = {
      "app.kubernetes.io/part-of" = "artrekha"
      "artrekha.io/cell"          = "true"
      # The cell gateway needs NET_ADMIN to load nftables in the pod's own network namespace.
      "pod-security.kubernetes.io/enforce" = "privileged"
      "pod-security.kubernetes.io/warn"    = "baseline"
    }
  }
}

resource "helm_release" "shared" {
  name      = "fleet-shared"
  namespace = kubernetes_namespace_v1.shared.metadata[0].name
  chart     = var.chart_dir
  wait      = true
  timeout   = 900

  values = [yamlencode(merge(local.common_values, {
    component = "shared"
    shared = {
      litellmMasterKey   = var.shared.litellm_master_key
      litellmDbPassword  = var.shared.litellm_db_password
      tykGwSecret        = var.shared.tyk_gw_secret
      tykRedisPassword   = var.shared.tyk_redis_password
      llmApiBase         = var.shared.llm_api_base
      llmApiKey          = var.shared.llm_api_key
      llmWorkerModel     = var.shared.llm_worker_model
      llmPlannerModel    = var.shared.llm_planner_model
      llmFastModel       = var.shared.llm_fast_model
      spiderfootMode     = var.shared.spiderfoot_mode
      spiderfootUser     = var.shared.spiderfoot_user
      spiderfootPassword = var.shared.spiderfoot_password
      privateLlmModel    = var.shared.private_llm_model
      privateLlmBaseUrl  = var.shared.private_llm_base_url
      privateLlmApiKey   = var.shared.private_llm_api_key
      cells              = [for id, c in var.cells : { id = id, shimToken = c.shim_cell_token }]
      steerEventSinks    = join(",", [for id, c in var.cells : "${id}=http://control-plane.${kubernetes_namespace_v1.cell[id].metadata[0].name}.svc:8790|${c.submitter_token}"])
    }
  }))]
}

resource "helm_release" "cell" {
  for_each   = var.cells
  name       = "cell"
  namespace  = kubernetes_namespace_v1.cell[each.key].metadata[0].name
  chart      = var.chart_dir
  wait       = true
  timeout    = 900
  depends_on = [helm_release.shared]

  values = [yamlencode(merge(local.common_values, {
    component = "cell"
    cell = {
      id                 = each.key
      dbIp               = each.value.db_ip
      operator           = each.value.operator
      approver           = each.value.approver
      ttlMinutes         = each.value.ttl_minutes
      llmModel           = each.value.llm_model
      spiderfootUrl      = var.shared.spiderfoot_mode == "external" ? var.shared.spiderfoot_url : ""
      pinnedPubkeySha256 = each.value.pinned_pubkey_sha256
      artexDbPassword    = each.value.artex_db_password
      artexSecretKey     = each.value.artex_secret_key
      artexAdminPassword = each.value.artex_admin_password
      cellLitellmKey     = each.value.cell_litellm_key
      shimCellToken      = each.value.shim_cell_token
      submitterToken     = each.value.submitter_token
      operatorToken      = each.value.operator_token
      approverToken      = each.value.approver_token
      viewerToken        = each.value.viewer_token
      egressIp           = each.value.egress_ip
      egressMode         = each.value.egress_mode
      redirectorHost     = each.value.redirector_host
      uaPolicy           = each.value.ua_policy
      customUa           = each.value.custom_ua
      jitterEnabled      = each.value.jitter_enabled
      jitterMinMs        = each.value.jitter_min_ms
      jitterMaxMs        = each.value.jitter_max_ms
      storage            = { artexData = "20Gi", artexDb = "10Gi", controlPlane = "1Gi" }
    }
  }))]
}

output "cells" {
  value = { for id, c in var.cells : id => {
    namespace     = "artex-${id}"
    control_plane = "kubectl -n artex-${id} port-forward svc/control-plane ${18800 + c.index}:8790"
    artex         = "kubectl -n artex-${id} port-forward deploy/cell ${18700 + c.index}:8787"
  } }
}
