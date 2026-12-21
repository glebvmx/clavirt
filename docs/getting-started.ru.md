# Среда разработки

[English](getting-started.md) · [Обзор](../README.ru.md)

В отдельной среде Debian 13 amd64 установите системные пакеты от
администратора. Отдельно добавьте Go 1.27.5 в PATH. Для примера достаточно
заголовков и библиотек libvirt. Доступ к сокету libvirt, устройству KVM
и внешним учётным записям не требуется.

~~~sh
apt-get install --no-install-recommends build-essential pkg-config libvirt-dev ca-certificates bash
~~~

Остальные команды выполняйте без прав администратора из корня репозитория.
После загрузки и проверки зависимостей всех трёх модулей тесты используют
локальный кеш. Для адаптера включены CGO и тег libvirt.

~~~sh
go version
pkg-config --modversion libvirt
make deps
GOPROXY=off make test
GOPROXY=off make demo
~~~

Демонстрация собирает `clavirtctl` и `clavirtd` во временном каталоге,
дважды выполняет `clavirtctl init` и запрашивает список ВМ через
`clavirtctl list` по локальному TLS-соединению. При завершении каталог удаляется.

Временный проект не содержит дисков и рабочих ВМ. Запросы можно изучить
в [TestDemo](../examples/demo_test.go). Разрешите локальные соединения и запуск
программ из временного каталога. Оставьте проверку TLS включённой.
