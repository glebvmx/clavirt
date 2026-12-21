# CLAVIRT · Developer Alpha

[Русский](README.ru.md) · [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Changes](CHANGELOG.md)

CLAVIRT manages virtual machines on Linux through an HTTP API. The Go
executor records operations in SQLite and uses libvirt to work with
QEMU/KVM. The `clavirtctl` command and web portal both use the API.

This release is a **read-only source preview** for developers. The included
daemon requires a simulated host. It cannot run a production hypervisor.
The daemon enforces read-only access. The `clavirtctl` client can write
when pointed at another API. Use the local demo to try this release.

## Try the project

On Debian 13 amd64 with Go 1.27.5, a C compiler, pkg-config, libvirt
development headers, Bash and Make, run the following as a regular user.

~~~sh
make deps
make demo
~~~

The demo starts the daemon on a temporary loopback port. It initializes the
project twice, checks the TLS API, reads an empty VM inventory through the CLI,
verifies that a viewer cannot create a VM and signs in to the project portal.
It closes the daemon and removes temporary files on exit. The check runs
automatically without opening a browser. No VM or host network is created.

~~~text
demo on loopback TLS | viewer | create denied (403) | 0 VMs | portal OK
~~~

[Setup and tests](docs/getting-started.md) · [Contributing](CONTRIBUTING.md) · [Reporting security issues](SECURITY.md)

## Explore Terraform

The [Terraform provider](terraform-provider-clavirt/README.md) includes
source and tests. The [HCL example](examples/terraform) connects a VPC,
two subnets, a NAT gateway, a security group, an application load balancer
and Managed PostgreSQL. Install Terraform 1.17.2 and Python 3 separately.
After `make deps`, run `GOPROXY=off make terraform-plan` to inspect nine
proposed resources without applying changes.

## Source guide

| Path | Responsibility |
| --- | --- |
| [cmd/clavirtctl](cmd/clavirtctl) | Source of the `clavirtctl` command |
| [internal/httpserver](internal/httpserver) | API, project access, browser sessions and portal |
| [internal/executor](internal/executor) | Operation execution and recovery |
| [internal/store](internal/store) | SQLite state, operation journal and project audit |
| [libvirt-backend](libvirt-backend) | Native adapter and clavirtd entry point |
| [examples](examples) | End-to-end developer example |

[Apache-2.0](LICENSE) covers original CLAVIRT code and documentation.
[Third-party notices](THIRD_PARTY_NOTICES.md) cover dependencies and browser assets.
