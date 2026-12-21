# CLAVIRT Terraform provider

[Русский](README.ru.md) · [Overview](../README.md) · [Example](../examples/terraform)

The provider calls the project HTTP API. The server owns resource changes
and the operation journal. This source preview includes no provider binary,
registry publication, production configuration or state.

## Try a local plan

Use the [development environment](../docs/getting-started.md) with Python 3
and Terraform CLI 1.17.2 installed separately. From the repository root, run
as a regular user.

~~~sh
make deps
GOPROXY=off make terraform-plan
~~~

The script builds a local development plugin from this module. Version
`0.0.0` is a placeholder in a temporary filesystem mirror. The provider
address `glebvmx/clavirt` resolves locally. The script runs `fmt -check`,
`init -backend=false`, `validate` and `plan -refresh=false` in a fresh directory.
It checks the nine proposed creations and removes the plan and mirror on exit.
No cloud login, KVM device or running API is required.

## Read the example

| File | What it describes |
| --- | --- |
| [main.tf](../examples/terraform/main.tf) | Local endpoint and synthetic IDs for an existing app VM and proxy VM |
| [network.tf](../examples/terraform/network.tf) | One VPC, app and database subnets, outbound NAT for apps and a security group for DNS and HTTPS |
| [alb.tf](../examples/terraform/alb.tf) | An application load balancer with an HTTP route, a health check, a certificate reference and a Git SSH target |
| [postgresql.tf](../examples/terraform/postgresql.tf) | Managed PostgreSQL 17 with deletion protection, an extra user and a database |

The `member` block sizes both the primary and standby VMs. The database
expects a VPC access group named `app-clients` to exist. The separate
`clavirt_security_group.apps` resource controls outbound traffic. Its ID
cannot be used as `apps_group`.

The example models dependencies only. The app and proxy guests, certificate
and images are placeholders. The address on loopback and the offline marker
cannot authenticate to a real project. Keep this example offline. It never
runs `apply`. A successful plan does not test traffic, SQL or recovery.
The public demo daemon allows reads only.

## Other resources

[Provider registration](internal/provider/provider.go) lists all eleven
resource types and the `clavirt_vm` data source. The remaining resources
cover VM lifecycle, project SSH access and `clavirt_postgresql_cluster`.
That last resource expects two prepared PostgreSQL guests and manages their
private endpoint and roles. The managed service in the example has a
different lifecycle and uses `clavirt_managed_postgresql`.

[Dependencies and notices](../THIRD_PARTY_NOTICES.md)
