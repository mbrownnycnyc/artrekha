terraform {
  required_version = ">= 1.6.0"

  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }

  # The setup wizard passes -backend-config=path=<DATA_DIR>/setup/docker/terraform.tfstate,
  # so state (which contains secrets) stays in the console's data directory, not the repo.
  backend "local" {}
}
