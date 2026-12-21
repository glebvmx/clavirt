package main

import (
	"github.com/glebvmx/clavirt/terraform-provider-clavirt/internal/provider"
	"github.com/hashicorp/terraform-plugin-sdk/v2/plugin"
)

func main() {
	plugin.Serve(&plugin.ServeOpts{ProviderFunc: provider.Provider, ProviderAddr: "registry.terraform.io/glebvmx/clavirt"})
}
