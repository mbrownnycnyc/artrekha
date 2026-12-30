output "cells" {
  description = "Where each cell's consoles listen (loopback on the Docker host)."
  value = { for id, c in { for k, v in var.cells : k => v.index } : id => {
    control_plane = "http://127.0.0.1:${18800 + c}"
    artex         = "http://127.0.0.1:${18700 + c}"
    project       = "artex-${id}"
  } }
}

output "spiderfoot_ui" {
  value = "http://127.0.0.1:5001"
}

output "fleet_console_admin" {
  description = "Fleet console first admin (accounts mode). Sign in, then create named accounts in System > Accounts."
  value       = { username = "fleet-admin", password = local.fleet_console_admin_password }
  sensitive   = true
}

