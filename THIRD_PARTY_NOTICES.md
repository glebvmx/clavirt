# Third-party software

The source archive includes the following browser assets. Keep their license
texts with copies of the assets, including copies served by the portal.

| Component | Files | License |
| --- | --- | --- |
| xterm.js 6.0.0 | xterm.js, xterm.css | [MIT](internal/httpserver/serial_assets/LICENSE) |
| xterm FitAddon 0.11.0 | addon-fit.js | [MIT](internal/httpserver/serial_assets/LICENSE.addon-fit) |

[Asset sources and integrity values](internal/httpserver/serial_assets/README.md)

## Dependencies fetched by Go

The [main module](go.mod) and [libvirt adapter](libvirt-backend/go.mod)
pin versions. Their go.sum files record checksums. The Go toolchain and
external module sources are installed separately. When distributing a
binary, review the license files for the modules actually linked, including
embedded code and additional notices such as PATENTS in golang.org/x/sys.

| Module | Version |
| --- | --- |
| modernc.org/sqlite | v1.34.5 |
| libvirt.org/go/libvirt | v1.11004.0 |
| github.com/dustin/go-humanize | v1.0.1 |
| github.com/google/uuid | v1.6.0 |
| github.com/mattn/go-isatty | v0.0.20 |
| github.com/ncruces/go-strftime | v0.1.9 |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748-24d4a6f8daec |
| golang.org/x/sys | v0.22.0 |
| modernc.org/libc | v1.55.3 |
| modernc.org/mathutil | v1.6.0 |
| modernc.org/memory | v1.8.0 |

The [Terraform provider module](terraform-provider-clavirt/go.mod) lists
its own dependencies, including Terraform Plugin SDK v2.35.0. The
[checksums](terraform-provider-clavirt/go.sum) accompany that module.
Go downloads these dependencies separately. Terraform CLI is an external
tool. Its source and binaries are not included.

The Go bindings for libvirt use the MIT license. The system libvirt
libraries are installed separately. This repository contains no Linux
kernel, KVM modules, QEMU binaries, ZFS modules, VM disks or OS image.
