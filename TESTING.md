# Bionic 4 · Functional tests / Функциональные испытания

[English](#english) · [Русский](#русский) · [Data / Данные](#evidence) · [README](README.md)

## English

**12 December 2026 · Passed within the tested scope.** The installed fwknop client
and fwknopd server worked together in an Ubuntu 18.04.6 LTS amd64 VM under
QEMU/KVM. The test programme remains open. Release acceptance is pending.

### What worked

- **Client.** The unprivileged client identified itself as fwknop 2.6.11,
  FKO protocol 3.0.0. In the first positive trial (6E.7D.3) one invocation
  returned 0 with no automatic retries. The server stayed up and the IPv4
  ruleset gained exactly one matching rule. Existing rules kept their order.
  Client exit status alone was insufficient to establish this result.
- **Server.** Build 24 entered its event loop, handled SIGTERM and exited
  with status 0. Under the 30-minute runtime limit, systemd recorded
  `Result=timeout` for the unit. An explicit stop in a separate run completed
  successfully. On restart the daemon updated the retained PID file and held
  the write lock. After shutdown no lock or open descriptor was observed.
- **Rule lifetime.** In all three timed trials the temporary rule disappeared
  while the daemon was running. The active baseline then remained stable for
  at least three seconds. [Timing data](#evidence) give bounds on removal.
- **Digest cache.** In 6E.8 and 6E.9 the file grew from 66 to 156 bytes.
  In 6E.9 the original bytes remained at the beginning of the file. All five
  later snapshots matched the post-request contents byte for byte, including
  after expiry, stop, restart and final shutdown. The inode and mode `0600`
  stayed the same. Replay rejection was outside this test.
- **Diagnostics.** R2 recorded 13 journal entries, including two expected
  systemd timeout warnings. The separate 6E.10 run produced 12 foreground
  lines. The checks found no duplicate lines, warning markers, exact matches
  to the test keys or signs of truncation. The retained report contains
  classifications and sizes. The original foreground text was discarded.

### How to interpret the results

The first positive trial used a temporary daemon (R3) in a separate network
namespace with loopback only. R2 ran in the parent namespace. Its journal
documents its own lifetime. R3 began with an empty IPv4 export and ended with
the initialized filter table, three built-in chains and no rules. This matched
the initialized reference. The initial and final exports differed. The parent
IPv4 and IPv6 snapshots matched their references at the observation points.

The timed trials used fresh lab keys, loopback UDP port 62201, a request for
TCP port 443 and a server timeout of 30 seconds. They measured rule changes.
They did not measure a TCP connection, external reachability, end-to-end
latency or the number of packets on the wire. The 382 samples came from
three runs with different objectives. Stage 6E.11 reanalysed those runs.

**B4-OBS-EXP-01 remains open.** The source at the tested revision reads
whole seconds from the server clock and adds the timeout. All three markers
also equal the whole second of client launch plus 30. Client launch and
server processing are distinct events. A marker computed this way can leave
less than 30 seconds from insertion. Two measured upper bounds were below
30 seconds. No removal interval lay entirely before its marker. Whether the
timeout should guarantee a minimum lifetime remains a separate question.

### Remaining work

Confirm client and library build provenance, assess resource use over a
longer run, test package installation and upgrades, and review the remaining
acceptance criteria. Multi-user coverage is deferred. See the
[build guide](docs/bionic/BUILD.md) and [lab guide](lab/README.md) for the
separate build and kernel regression procedures.

## Русский

**12 декабря 2026 года · Испытания пройдены в проверенном объёме.**
Установленные клиент fwknop и сервер fwknopd успешно отработали вместе
в VM с Ubuntu 18.04.6 LTS amd64 под QEMU/KVM. Программа испытаний остаётся
открытой. Решение о выпуске ещё предстоит принять.

### Что подтвердили

- **Клиент.** При запуске от обычного пользователя клиент сообщил версию
  fwknop 2.6.11 и протокол FKO 3.0.0. В первом успешном опыте (6E.7D.3)
  клиент завершился с кодом 0 после одного запуска без автоматических
  повторов. Сервер продолжил работу. В IPv4 появилось ровно одно правило,
  соответствующее запросу. Порядок прежних правил сохранился. Вывод основан
  на сравнении снимков firewall и результате клиента.
- **Сервер.** Build 24 вошёл в основной цикл, обработал SIGTERM и завершился
  с кодом 0. По достижении 30-минутного лимита systemd зарегистрировал для
  службы `Result=timeout`. В отдельном прогоне явная остановка прошла штатно.
  При повторном запуске демон обновил сохранённый PID-файл и удерживал
  блокировку записи. После остановки проверка не обнаружила блокировок
  и открытых дескрипторов файла.
- **Время жизни правила.** Во всех трёх прогонах временное правило исчезло
  при работающем демоне. В следующие три секунды состояние оставалось
  стабильным. [Таблица измерений](#evidence) показывает границы времени удаления.
- **Digest-кэш.** В 6E.8 и 6E.9 размер файла вырос с 66 до 156 байт.
  В 6E.9 исходные байты сохранились в начале файла. Во всех пяти последующих
  точках содержимое побайтово совпало со снимком после запроса, в том числе
  после истечения правила, остановки, перезапуска и окончательного завершения.
  Inode и права `0600` сохранились. Отклонение повторных пакетов не проверяли.
- **Диагностика.** В журнале R2 было 13 записей, включая два ожидаемых
  предупреждения systemd о тайм-ауте. В отдельном прогоне 6E.10 демон вывел
  12 строк. Проверки не выявили дубликатов, маркеров предупреждений, точных
  совпадений с тестовыми ключами или признаков усечения. В отчёте сохранены
  категории и размеры сообщений. Исходный текст вывода удалён.

### Как читать результаты

Первый успешный запрос обработал временный демон R3 в отдельном сетевом
пространстве имён с единственным интерфейсом loopback. Журнал R2 описывает
работу другого экземпляра в родительском пространстве. Начальный снимок
IPv4 у R3 был пустым. После завершения R3 осталась таблица filter с тремя
встроенными цепочками без правил. Итог совпал с эталоном после инициализации
и отличался от пустого начального снимка. В родительском пространстве снимки
IPv4 и IPv6 совпали с эталонами в контрольных точках.

Для измерений использовали новые лабораторные ключи, loopback, UDP-порт
62201, запрос для TCP-порта 443 и серверный тайм-аут 30 секунд. Измеряли
изменения правил. Установление TCP-соединения, доступность извне, сквозную
задержку и количество сетевых пакетов не проверяли. Всего сделали 382 замера
в трёх прогонах с разными задачами. На этапе 6E.11 повторно обработали эти данные.

**B4-OBS-EXP-01 остаётся открытым.** В проверенной версии сервер берёт
время в целых секундах и прибавляет тайм-аут. Во всех трёх опытах метка
также совпала с целой секундой запуска клиента плюс 30. Запуск клиента
и обработка запроса сервером происходят в разные моменты. При таком расчёте
после вставки правила до метки может оставаться меньше 30 секунд. В двух
опытах верхняя граница времени жизни оказалась меньше 30 секунд. Ни один
интервал удаления не лежал целиком до метки. Остаётся уточнить, должен ли
тайм-аут гарантировать минимальную длительность доступа.

### Что осталось проверить

Уточнить происхождение сборок клиента и библиотеки, измерить потребление
ресурсов при длительной работе, проверить установку и обновление пакетов,
пересмотреть оставшиеся критерии приёмки. Многопользовательские испытания
отложены. Отдельные процедуры описаны в [руководстве по сборке](docs/bionic/BUILD.md)
и [руководстве лаборатории](lab/README.md).

## Evidence

### Build identity / Идентификация сборок

| Component / Компонент | Evidence / Основание |
|---|---|
| Debian packages / Пакеты | `2.6.11-0+local.bionic4` · amd64 · `fwknop-client`, `fwknop-server`, `libfko3` |
| Server / Сервер | Build 24 · runtime banner / журнал запуска · `93c7861a27ba` |
| Source / Исходники | [`93c7861a27baa9127313f420e5219600d578339c`](https://github.com/ironmist45/fwknop/commit/93c7861a27baa9127313f420e5219600d578339c) |
| Client / Клиент | Build 21 · maintainer report / данные сопровождающего · expected commit / ожидаемый коммит `7c82f1c33969eb3a26e7e6146662a32b54417b14` |
| Expiry calculation / Расчёт метки | [Server clock / Часы сервера](https://github.com/ironmist45/fwknop/blob/93c7861a27baa9127313f420e5219600d578339c/server/fw_util_iptables.c#L1773-L1781) · [Addition / Сложение](https://github.com/ironmist45/fwknop/blob/93c7861a27baa9127313f420e5219600d578339c/server/fwk_budget.c#L29-L39) |

### Timing / Время жизни

| Run / Прогон | Samples / Замеры | Lifetime bounds, s / Границы, с¹ | Removal relative to marker, ms / Удаление относительно метки, мс |
|---|---:|---:|---:|
| 6E.8 | 129 | 29.630781 … 30.172753 | +13.397 … +286.261 |
| 6E.9 | 127 | 29.247179 … 29.768563 | −170.691 … +88.964 |
| 6E.10 | 126 | 28.939757 … 29.474714 | −113.385 … +152.915 |

¹ The refined upper bounds use the last sample before first detection when
available. A range spanning zero leaves the order of removal and marker uncertain.

¹ Для уточнения верхней границы использован последний замер перед первым
обнаружением правила, если он был. Когда интервал включает ноль, порядок
удаления и наступления метки определить нельзя.

### Archived results / Архивы результатов

The maintainer verified all three archives on Arch Linux. The archives are
held separately from the repository. Counts include repeated references across archives.

Все три архива проверены на Arch Linux и хранятся отдельно от репозитория.
Количество записей включает повторяющиеся материалы в разных архивах.

| Stage / Этап | Bytes / Байт | Records / Записи | SHA-256 (.tar.gz) |
|---|---:|---:|---|
| 6E.5F | 30393 | 287 | `82344e01d4486c4472af94e99ecf8226e355feabed87424f1e5d696e4d96bef3` |
| 6E.7 | 54855 | 415 | `91010c83c6c35d92bbb606fddb573527ee33bde785623cc38b86a2aa0a52c458` |
| 6E.8–11 | 27340 | 102 | `7fafd31fbc0b0c5cc31cffc61f5613f94ccfb4c5fb15e3ca53d3bdb60d011b32` |
