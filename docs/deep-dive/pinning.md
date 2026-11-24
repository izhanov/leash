# Разбор pinning: хуки и maps переживают leashd (D23)

Как устроена жизнь BPF-объектов в ядре и почему leashd пинит свои хуки и
maps в bpffs. Код: `internal/loader/pin.go`, `internal/loader/loader.go`, плюс
восстановление состояния в `track.go`, `detect/endpoints.go`,
`classify/classify.go`.

Статус на 2026-11-03: observe. Для enforce (шаг 2) это условие корректности:
без pin политики снимаются вместе с упавшим leashd.

## Проверка на живых ядрах

| | leash-dev (6.8) | leash-515 (5.15) |
|---|---|---|
| tp_btf (raw_tracepoint link) живёт после выхода процесса | ✓ | ✓ |
| kprobe (perf_event link) живёт после выхода процесса | ✓ | ✓ (bpftool 5.15 пишет `type 7`) |
| `rename` нового pin поверх старого отцепляет старый link | ✓ 12 → 24 → 12 | ✓ |
| `flock` на каталоге bpffs, второй получает `EAGAIN` | ✓ | ✓ |
| `TestPin` (`go test -exec sudo ./internal/loader`) | ✓ | ✓ |
| `kill -9` leashd: хуки на месте, в `tracked` 2 процесса | ✓ | ✓ |
| Перезапуск: та же сессия, события из ringbuf за время простоя | ✓ | ✓ |
| `leashd unpin`: хуков нет, каталога нет | ✓ | ✓ |

## 0. Кто держит BPF-объект

Программа, map и link в ядре — объекты со счётчиком ссылок. Объект живёт,
пока его держит хоть кто-то:

```
                ┌──────────── FD в процессе (leashd)
программа ◄─────┤
   ▲            └──────────── pin в bpffs (/sys/fs/bpf/...)
   │
 link ◄──── FD или pin          map ◄──── FD, pin или программа, которая её использует
   │
   ▼
 хук в ядре (tracepoint, kprobe, LSM)
```

У старых типов attach хук держит программу сам: tc и XDP через netlink,
cgroup через `BPF_PROG_ATTACH`. Такая программа висит на интерфейсе, пока её
не снимут через `tc`, `ip link` или `bpftool ... detach`. Отсюда представление,
что программу из ядра убирает только bpftool.

Наши хуки идут через `bpf_link` (tp_btf и fentry с 5.7, kprobe через perf
link с 5.15). Link — это FD. Когда процесс выходит, ядро закрывает его FD,
счётчик link падает в ноль, хук отцепляется, следом освобождаются программа и
её maps. Так задумано: упавший процесс не оставляет в ядре «сирот».

Для observe это дыра в данных. Для enforce это fail-open: если leashd упал,
политики перестают действовать. Pin в bpffs — вторая ссылка, которая не
зависит от процесса.

bpftool тоже не может «удалить» программу, которую держит чужой FD: он
удаляет pin (`rm`) или отцепляет link (`bpftool link detach`, с 5.9).

## 1. bpffs и раскладка

```
/sys/fs/bpf/leash/          0700, flock держит работающий leashd
├── links/
│   ├── sched_process_exec  raw_tracepoint link
│   ├── sched_process_fork
│   ├── sched_process_exit
│   ├── security_file_open  perf_event link (kprobe)
│   └── ...                 по имени хука, 12 штук
└── maps/
    ├── events              ringbuf
    ├── drops               счётчик потерь, per-CPU
    ├── tracked             tgid → session_id
    ├── track_comms         имена из -track
    ├── exit_reported       дедупликация exit
    ├── opens_seen          дедупликация открытий
    └── llm_endpoints       адреса LLM API → id endpoint
```

- bpffs живёт в памяти. Pins переживают процесс, но не перезагрузку: после
  загрузки системы leashd стартует с нуля, его поднимает systemd.
- В именах нельзя ставить точку: `bpf_lookup` в ядре отвечает `EPERM` («dots
  are reserved»). Поэтому временный pin называется `<хук>_new`, а не `.new`.
- Перед работой `openPins` проверяет `statfs`: если каталог не на bpffs
  (`BPF_FS_MAGIC`), ошибка сразу подсказывает, как смонтировать.
- Link назван по хуку, а не по программе: при обновлении программа может
  поменяться, а хук останется тем же, и pin заменит старый.

## 2. Maps: переиспользовать или начать заново

cilium/ebpf пинит map, если в её spec стоит `Pinning: PinByName`, а в
`CollectionOptions.Maps.PinPath` задан каталог. Если pin уже есть, загрузчик
открывает существующую map вместо создания новой.

```go
ms.Pinning = ebpf.PinByName                   // pins.prepare
opts.Maps.PinPath = "/sys/fs/bpf/leash/maps"
pspec.LoadAndAssign(&o.process, opts)
```

Три объекта (process, file, net) делят `events`, `drops` и `tracked` через
`MapReplacements`. Пинятся они только у process; `prepare` пропускает
заменённые maps, иначе объект попытался бы пинить чужую map второй раз.

**Смена layout.** Новая версия leashd могла изменить размер ключа, значения
или `max_entries`. Перед загрузкой `prepare` открывает pin и сравнивает его со
spec через `MapSpec.Compatible`. При расхождении pin удаляется и создаётся
новая пустая map; в лог идёт предупреждение. Старые программы, пока их links
не заменены, работают со старой map: она живёт, пока её держат программы.

`TestPin` проверяет это на `track_comms`, запиненной с другим layout:

```
WARN pinned map changed layout, starting it empty map=track_comms
     err="KeySize: 4 changed to 16, ValueSize: 4 changed to 1, MaxEntries: 1 changed to 64"
```

**Что не пинится.** `exec_bufs` и `file_bufs` — scratch-память на CPU для
сборки записи, состояния в них нет.

## 3. Links: make-before-break

Перезапуск и обновление бинарника идут по одной процедуре:

```
1. загрузить новые программы (с теми же pinned maps)
2. прицепить их ко всем хукам          ← сейчас на хуке две программы
3. для каждого хука:
     pin нового link в links/<хук>_new
     rename links/<хук>_new → links/<хук>   ← старый pin исчезает,
                                               старый link отцепляется
4. удалить pins хуков, которых в новой версии нет
```

На шаге 2 на каждом хуке по две программы. События в этот момент могут
задвоиться (exit и повторные открытия гасят `exit_reported` и `opens_seen`,
общие для обеих версий). Зато хук ни на миг не остаётся без программы: для
enforce это значит, что запрет действует без окна.

**Почему не `BPF_LINK_UPDATE`.** Ядро умеет атомарно подменить программу в
link, но только для cgroup, XDP, netns, iter и struct_ops. Для tracing и
perf_event links такого нет, поэтому замена идёт через новый link.

**Почему `os.Rename`, а не `link.Pin`.** `link.Pin` в cilium переносит pin
через `renameat2(RENAME_NOREPLACE)` и не заменяет существующий файл. Здесь
замена — весь смысл, поэтому нужен обычный `rename`. В bpffs он заменяет
цель; inode старого pin освобождается и отпускает свою ссылку на link.

Если attach на шаге 2 не удался, `Load` закрывает новые links и выходит с
ошибкой. Старые pins не тронуты, старые хуки продолжают работать.

## 4. Один leashd на хост

Два leashd на одном каталоге сломали бы друг друга: второй подменил бы хуки
первого, а читали бы они один ringbuf и делили бы события. Поэтому `openPins`
берёт `flock(LOCK_EX|LOCK_NB)` на сам каталог, это работает и на bpffs.
Блокировку держит открытый FD, так что она снимается при любом выходе, в том
числе при `kill -9`.

```
leashd: pin /sys/fs/bpf/leash: another leashd uses it; to run one more, pass --pin ""
leashd: pin /sys/fs/bpf/leash: another leashd uses it; stop it first      (leashd unpin)
```

Для отладки рядом со службой: `-pin ""`. Такой экземпляр создаёт свои maps
без pin и работает, как раньше.

## 5. Состояние userspace после перезапуска

Ядро своё состояние сохранило. leashd восстанавливает своё:

| Что | Откуда | Где |
|---|---|---|
| События за время простоя | pinned `events`: sensor читает их первыми, переполнение в `drops` | `sensor.New` |
| Счётчик потерь | pinned `drops`, растёт через перезапуски | `Sensor.Stats` |
| Имена `-track` | `Track` удаляет из `track_comms` имена, которых нет в новом `-track` | `untrackOthers` |
| Адреса LLM API | `Adopt` берёт ключи из `llm_endpoints`; первый `Refresh` пишет их заново (id мог измениться), неподтверждённые удаляет | `Resolver.Adopt` |
| Роли процессов | `Sessions` обходит `/proc` от корня и берёт процессы из `tracked`, родителей раньше детей | `Objects.Sessions` |

**Seed classifier.** Классификатор узнаёт роль процесса (агент, внутренняя
программа агента) из событий exec и fork. Процессы, запущенные до старта
leashd, этих событий не дали. `Classifier.Seed` проигрывает для каждого
процесса fork от родителя и exec, ничего не отдавая наружу. Так `git` под
`claude` снова становится `agent_internal`, а `sed` под `sh` под `claude`
наследует эту роль, как наследовал бы при живом leashd.

Это же работает и при первом старте: агент, найденный по `-track` или по
открытому соединению, получает правильные роли для уже запущенных потомков.

## 6. Удаление

```
systemctl stop leashd
leashd unpin             # удаляет /sys/fs/bpf/leash, хуки отцепляются
```

`leashd unpin` при работающем leashd отказывается (flock занят). Если удалить pins
вручную при живом leashd, хуки останутся, пока он работает, и снимутся на его
выходе: их держат его FD.

- systemd unit: `Restart=always`, uninstall вызывает `leashd unpin`.
- Kubernetes: DaemonSet монтирует `/sys/fs/bpf` хоста как hostPath, иначе pins
  умрут вместе с контейнером.

## Ограничения

- Отложенные события fold (tmp + rename, scan, fork) упавшего leashd
  потеряны: они жили в его памяти.
- Пока leashd нет, события копятся только в пределах ringbuf, остальное
  уходит в `drops`.
- `opens_seen` переживает перезапуск: файл, прочитанный до него, после
  перезапуска не будет показан повторно.
- Если обновление упало посреди шага 3, часть хуков работает на новой версии,
  часть на старой. Каждый хук при этом работает. Следующий старт выравнивает.
- Политики шага 2 (`sessions`, `policies`) должны записываться в новые maps до
  шага 3, когда их layout изменился. Иначе новые программы начнут с пустыми
  правилами.
