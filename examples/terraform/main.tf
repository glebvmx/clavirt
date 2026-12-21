terraform {
  required_providers {
    clavirt = {
      source = "glebvmx/clavirt"
    }
  }
}

provider "clavirt" {
  endpoint   = "https://127.0.0.1:1"
  token_file = abspath("offline.fixture")
}

# Synthetic IDs stand in for prepared guests, not Terraform-managed VMs.
locals {
  app_vm     = "vm-101"
  proxy_vm   = "vm-102"
  db_clients = "app-clients" # Existing VPC access group, not an egress resource ID.
}
