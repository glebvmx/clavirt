# Development environment / Среда разработки

Use a disposable Debian 13 amd64 development environment. Install the
following packages as administrator. Install Go 1.27.5 separately and
put it on PATH. The example uses libvirt headers and shared libraries.
It needs no libvirt socket, KVM device, cloud account or external login.

В отдельной среде Debian 13 amd64 установите системные пакеты от
администратора. Отдельно добавьте Go 1.27.5 в PATH. Для примера достаточно
заголовков и библиотек libvirt. Доступ к сокету libvirt, устройству KVM
и внешним учётным записям не требуется.

~~~sh
apt-get install --no-install-recommends build-essential pkg-config libvirt-dev ca-certificates bash
~~~

Run the rest as an unprivileged user from the repository root. The first
step downloads and verifies dependencies for both modules. The subsequent
checks use the local cache. The daemon tests enable CGO and the libvirt tag.

Остальные команды выполняйте без прав администратора из корня репозитория.
После загрузки и проверки зависимостей обоих модулей тесты используют
локальный кеш. Для адаптера включены CGO и тег libvirt.

~~~sh
go version
pkg-config --modversion libvirt
make deps
GOPROXY=off make test
GOPROXY=off make demo
~~~

The temporary project has no disks or real guests. To inspect the requests,
read [TestDemo](../examples/demo_test.go). If the system blocks loopback
connections or execution from the temporary directory, choose an isolated
development environment with those capabilities. Keep TLS validation on.

Временный проект не содержит дисков и рабочих ВМ. Запросы можно изучить
в [TestDemo](../examples/demo_test.go). Для запуска нужны соединения через
loopback и возможность запускать программы из временного каталога. При
ограничениях выберите подходящую изолированную среду с проверкой TLS.
