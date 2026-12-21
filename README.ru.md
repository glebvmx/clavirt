# CLAVIRT · Альфа для разработчиков

[English](README.md) · [Архитектура](docs/architecture.ru.md) · [Планы](docs/roadmap.ru.md) · [Изменения](CHANGELOG.ru.md)

CLAVIRT управляет виртуальными машинами Linux через HTTP API. Исполнитель
на Go записывает операции в SQLite и работает с QEMU/KVM через libvirt.
Клиент `clavirtctl` и веб-портал обращаются к одному API.

В этой версии демон `clavirtd` работает с имитацией хоста и разрешает
только чтение. При подключении к другому API команды `clavirtctl` могут
изменять ресурсы. Для знакомства с альфой используйте локальный пример.

## Первый запуск

Подготовьте Debian 13 amd64, Go 1.27.5, компилятор C, pkg-config, заголовки
libvirt, Bash и Make. Выполните команды от обычного пользователя.

~~~sh
make deps
make demo
~~~

Пример дважды инициализирует временный проект, запускает локальный TLS API,
читает пустой список ВМ через `clavirtctl`, проверяет запрет создания ВМ для роли
viewer и выполняет вход в портал. Проверка проходит без браузера.
После проверки демон завершается, временное состояние удаляется. Пример
не создаёт ВМ и не меняет сеть хоста.

~~~text
demo on loopback TLS | viewer | create denied (403) | 0 VMs | portal OK
~~~

[Подготовка среды и тесты](docs/getting-started.ru.md) · [Обратная связь](CONTRIBUTING.ru.md) · [Безопасность](SECURITY.ru.md)

## Пример Terraform

В репозиторий входят [исходники и тесты провайдера](terraform-provider-clavirt/README.ru.md).
[Пример на HCL](examples/terraform) связывает VPC, две подсети, шлюз NAT,
группу безопасности, балансировщик приложений и управляемый PostgreSQL.
Установите Terraform 1.17.2 и Python 3. После `make deps` выполните
`GOPROXY=off make terraform-plan`. План покажет девять ресурсов без их создания.

## Где искать код

| Каталог | Назначение |
| --- | --- |
| [cmd/clavirtctl](cmd/clavirtctl) | Командный клиент `clavirtctl` |
| [internal/httpserver](internal/httpserver) | API, проверка прав, сессии и портал |
| [internal/executor](internal/executor) | Исполнение и восстановление операций |
| [internal/store](internal/store) | Состояние SQLite, журнал операций и аудит |
| [libvirt-backend](libvirt-backend) | Адаптер libvirt и точка входа clavirtd |
| [examples](examples) | Проверяемый пример |

Собственный код и документация CLAVIRT распространяются по [Apache-2.0](LICENSE).
[Условия сторонних компонентов](THIRD_PARTY_NOTICES.md) приведены на английском языке.
