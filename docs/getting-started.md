# Development environment

[Русский](getting-started.ru.md) · [Overview](../README.md)

Use a disposable Debian 13 amd64 development environment. Install the
following packages as administrator. Install Go 1.27.5 separately and
put it on PATH. The example uses libvirt headers and shared libraries.
It needs no libvirt socket, KVM device, cloud account or external login.

~~~sh
apt-get install --no-install-recommends build-essential pkg-config libvirt-dev ca-certificates bash
~~~

Run the rest as an unprivileged user from the repository root. The first
step downloads and verifies dependencies for all three modules. The subsequent
checks use the local cache. The daemon tests enable CGO and the libvirt tag.

~~~sh
go version
pkg-config --modversion libvirt
make deps
GOPROXY=off make test
GOPROXY=off make demo
~~~

The demo builds `clavirtctl` and `clavirtd` in a temporary directory. It
runs `clavirtctl init` twice and calls `clavirtctl list` against a local
TLS endpoint. It removes the directory when it finishes.

The temporary project has no disks or real guests. To inspect the requests,
read [TestDemo](../examples/demo_test.go). If the system blocks loopback
connections or execution from the temporary directory, choose an isolated
development environment with those capabilities. Keep TLS validation on.
