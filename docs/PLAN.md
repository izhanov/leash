# leash: план реализации

> Мониторинг и контроль действий ИИ-агентов на серверах и в облаке через eBPF.
> Статус: план после интервью 2026-11-02. Реализацию разбираем по шагам.

## 1. Цели и позиционирование

**Проблема.** ИИ-агенты (coding agents, кастомные агенты на LangGraph или Agent SDK,
MCP-серверы) выполняют shell-команды, читают файлы и ходят в сеть от имени
пользователя. Классический runtime security (Tetragon, Falco, Tracee, KubeArmor)
видит syscalls, но не знает, что за ними стоит LLM и *почему* агент это сделал.

**Чем leash отличается от них.**

1. **Intent ↔ action.** Перехватываем LLM-трафик через TLS uprobes (промпты,
   `tool_use`, ответы) и связываем решения модели с реальными syscalls: «модель
   вызвала `Bash("curl … | sh")`» → `execve(curl)` → `connect(1.2.3.4:443)`.
2. **Сессии агента.** Дерево процессов агента (shell, MCP-серверы, субагенты)
   собирается в одну сессию с таймлайном.
3. **Динамический контроль.** Человек в панели говорит «этому агенту нельзя
   читать эти папки / запускать эти команды / ходить в эту сеть», и правило
   действует через миллисекунды: политики хранятся данными в BPF maps,
   программы не перезагружаются, агент не перезапускается.

**Рядом с нами.** AgentSight (eunomia-bpf) уже делает перехват TLS, сессии и
эвристическую корреляцию для рабочих станций; ActPlane той же команды делает
YAML-политики с enforce. leash отличается динамическими политиками на каждого
агента, упором на серверы и флот (DaemonSet/systemd, автодетект без запуска
«под» сенсором), детерминированной корреляцией без LLM в горячем пути и
открытым контрактом (protobuf, OTLP). Подробности: [prior-art.md](prior-art.md).

**Принципы.**

- Агент-агностичность: никакой инструментации кода агента, монитор *любого* процесса.
- Контроль в реальном времени, но без сюрпризов: любое правило можно сначала
  включить в режиме `audit` (только событие), потом переключить в `enforce`.
- Приватность по умолчанию: контент промптов не покидает узел без явного opt-in.

## 2. Зафиксированные решения

| # | Решение | Выбор |
|---|---------|-------|
| D1 | Модель продукта | OSS-сенсор + коммерческий control plane (позже) |
| D2 | Кого мониторим | Любой процесс, агентом его признаёт автодетект |
| D3 | Режим | Observe + динамический enforce в MVP; политики — данные в BPF maps |
| D4 | Окружения | Kubernetes, VM/bare metal, ephemeral sandboxes |
| D5 | Стек | Go + `cilium/ebpf` (`bpf2go`), eBPF на C, CO-RE |
| D6 | Минимальное ядро | Linux 5.15+ (BTF, ringbuf, BPF LSM) |
| D7 | Выход MVP | JSON lines (stdout/файл) + OTLP. Своего бэкенда в MVP нет |
| D8 | Детект агента | Автодетект по LLM egress |
| D9 | Приватность | По умолчанию метаданные + tool calls; полный текст по opt-in, с редакцией секретов |
| D10 | TLS в MVP | OpenSSL (динамический). Node/Bun после MVP |
| D11 | Ресурсы | Соло, 6–8 недель на MVP |
| D12 | Имя и место | `leash`, `~/evilmartians/leash` |
| D13 | Лицензии | Userspace Apache-2.0, eBPF-код Dual BSD/GPL (нужно для GPL-only helpers) |
| D14 | Dev-окружение | Lima на arm64-маке: `leash-dev` (Ubuntu 24.04, 6.8) + `leash-515` (Ubuntu 22.04, 5.15); x86_64 проверяем в CI |
| D15 | Module path | `github.com/izhanov/leash` |
| D16 | Бинарники | `leashd` (привилегированный демон-сенсор) + `leash` (CLI, клиент по gRPC через unix socket) |
| D17 | Схема событий | protobuf с первого дня (`api/v1`), gRPC между `leash` и `leashd`, позже тот же контракт для control plane |
| D18 | Архитектуры | amd64 + arm64 с первого дня; loader выбирает реализацию хука по возможностям ядра (fentry → kprobe) |
| D19 | «Этот агент» | Селектор по лейблам (бинарник, хост, k8s workload) на все сессии группы + ограничения конкретной живой сессии |
| D20 | Семантика правил | Ресурс (папка, файл, сеть) — основное, не обходится; инструмент (бинарник) — дополнительное, в UI помечено как обходимое |
| D21 | Enforcer | Уровни по `leash probe`: BPF LSM (`-EPERM`) → SIGKILL; fanotify для решений в userspace |
| D22 | Идентичность события | Каждое событие несёт хост → контейнер/под → сессию → ход агента; `session_id` присваивается при детекте и живёт в ядре |
| D23 | Жизнь BPF-объектов | Links и maps с состоянием пинятся в `/sys/fs/bpf/leash`: хуки и политики переживают падение и перезапуск leashd, снимаются только явно (`leashd -unpin`) |
| D24 | Объяснение агенту | Запрет делает только ядро (правила в maps → LSM `-EPERM` / SIGKILL), errno без текста. Причину и инструкции модель получает через адаптер агента: `leash hook` в hooks Claude Code (managed settings) берёт у leashd текст по `rule_id`. Текст в запросы к LLM через eBPF не вставляем |

## 3. Архитектура

```
┌──────────────────────────── node ─────────────────────────────┐
│ kernel                                                        │
│  tracepoints: sched_process_exec/fork/exit                    │
│  fentry/kprobe: security_file_open, tcp_connect, udp_sendmsg  │
│  uprobes: SSL_write/SSL_read(_ex) в libssl / node / bun       │
│  maps: tracked_pids (tgid → session_id), config, ringbuf      │
│          │ ringbuf                                            │
│ ─────────┼─────────────────────────────────────────────────── │
│ leash-agent (Go, userspace)                                   │
│  reader → enricher → session builder → LLM decoder            │
│        (cgroup→pod/container)   (proc tree)  (HTTP/SSE,       │
│                                               Anthropic/OpenAI)│
│        → correlator (intent↔action) → policy engine (CEL)     │
│        → redactor → exporters (JSONL, OTLP)                   │
└───────────────────────────────────────────────────────────────┘
```

### 3.1 Kernel side

- **Фильтрация в ядре.** Каждая программа первым делом проверяет `tracked_pids`
  и для неотслеживаемых процессов сразу выходит. Это главный рычаг по overhead.
  Исключение: probes, которые нужны для детекта (DNS, connect, TLS).
- **Наследование сессии.** На `sched_process_fork` дочерний tgid получает
  `session_id` родителя прямо в ядре, без гонки с userspace.
- **События:** exec (argv, cwd, uid, cgroup id), exit (код), file open (path,
  flags), connect (адрес, порт), DNS-запросы и ответы, TLS plaintext-чанки.
- **Большие payload.** Промпты бывают сотни КБ. Шлём чанками по ~16 КБ в
  ringbuf, сборка в userspace. Лимит на сессию настраивается.

### 3.2 Автодетект агента (D8)

1. Кэш DNS: какие IP получены резолвом LLM-доменов (`api.anthropic.com`,
   `api.openai.com`, Bedrock/Vertex endpoints, список настраивается) +
   локальные endpoints (Ollama `:11434`, vLLM).
2. Процесс делает `connect` на такой IP или в TLS plaintext видно
   `POST /v1/messages` / `/v1/chat/completions` / `/v1/responses` →
   tgid помечается корнем сессии.
3. Потомки, созданные *до* детекта, подбираются обходом `/proc`, новые
   наследуются в ядре.
4. Dev-утилита `leash run -- <cmd>` явно открывает сессию. Нужна для отладки
   и тестов, основной механизм детекта она не заменяет.
5. До автодетекта отслеживание начинается по имени процесса:
   `leashd -track claude,codex` (список `comm`; потомки наследуются в ядре,
   уже запущенные подхватываются из `/proc`). После шага 3 список остаётся
   ручным дополнением к детекту. Одного имени мало: агенты на Node и Python
   видны как `node` / `python3`, бинарник можно переименовать, а имя
   самописного агента клиента заранее неизвестно.

### 3.3 Перехват LLM-трафика (D10)

| Рантайм | Где TLS | Подход | MVP |
|---------|---------|--------|-----|
| Python (httpx, requests) | `libssl.so` | uprobe по символам | да |
| Node | OpenSSL статически в `node`, символы экспортированы | uprobe по символам в бинарнике | после MVP |
| Bun (Claude Code native) | BoringSSL статически, символы могут быть стрипнуты | поиск offset по сигнатурам, таблица версий | после MVP |
| Go | `crypto/tls` | uprobe на `(*Conn).Write/Read`, без uretprobe | нет |
| Rust (rustls, Codex CLI) | inline, нет стабильных символов | неясно | нет |

- fd TLS-потока берём трюком «вложенного syscall» (Pixie): флаг потока на входе
  в `SSL_write/SSL_read`, fd из socket-syscall внутри. Без смещений `struct ssl`.
- Протокол: в MVP только HTTP/1.1 (SDK по умолчанию). HTTP/2/HPACK после MVP.
- Стриминг: SSE-ответы собираем в userspace в полноценные `message` и `tool_use`.
- Адаптеры провайдеров: Anthropic Messages, OpenAI Chat Completions и Responses.
- Референсы: `ecapture` (Go + cilium/ebpf, OpenSSL/BoringSSL offsets), Pixie.

### 3.4 Корреляция intent ↔ action

- Из ответа модели берём `tool_use{name, input}`, из следующего запроса
  `tool_result`. Окно корреляции: от получения `tool_use` до отправки `tool_result`.
- Все действия процессов сессии в этом окне привязываются к tool call.
  Эвристики уточнения: совпадение команды из `Bash` input с argv `execve`,
  путей из `Read/Write/Edit` с `file_open`.
- Без intent (агент на Go или rustls) сессия и действия всё равно есть,
  просто без привязки к решениям модели.

### 3.5 Динамические политики (D3, D19–D21)

**Модель.** Правило = (кто, что, над чем, режим): `agent selector | session` ×
`read/write/exec/connect` × `папка | файл | бинарник | CIDR:порт` × `audit | enforce`.

**Данные в ядре:**
```
tracked_pids : tgid       → session_id      (наследуется на fork)
sessions     : session_id → agent_id        (назначает leashd по селекторам)
policies     : agent_id   → inner map       (HASH_OF_MAPS)
  inner      : {kind, dev, ino} | {cidr, port} → {verdict, mode, rule_id}
```

- **Папки:** на `file_open` обходим `dentry->d_parent` вверх (ограниченный
  цикл, ≤32 уровня) и ищем `{agent_id, dev, ino}` каждого предка. Не обходится
  через symlink, `..`, bind mount и chroot. Пути из панели leashd разрешает в
  mount namespace агента (`/proc/<pid>/root/...`) и переразрешает при
  пересоздании папок.
- **Бинарники:** `{dev, ino}` исполняемого файла на exec. Простые токены argv
  (первые N аргументов) в ядре, regex и сложное в userspace.
- **Сеть:** LPM trie по CIDR + порт на `connect`.
- **Атомарность:** новое правило строит новую inner map для agent_id, затем одна
  запись во внешнюю map подменяет её целиком.

**Enforcer по уровням** (выбор при старте по `leash probe`):

| Уровень | Механизм | Агент видит | Где |
|---|---|---|---|
| 1 | BPF LSM → `-EPERM` | `Permission denied` | `lsm=...,bpf`; arm64 6.4+ |
| 2 | fentry/kprobe + `bpf_send_signal(SIGKILL)` | процесс убит | везде |
| + | fanotify `FAN_OPEN_PERM` / `FAN_OPEN_EXEC_PERM` | `EPERM` | везде, решение в userspace |

**Быстрый и медленный путь.** Ядро: папки, бинарники, сеть, простые токены
argv. Userspace: CEL, regex, stateful-цепочки («прочитал секрет → egress»);
реакция через fanotify или SIGKILL.

**Управление.** gRPC API `leashd` (`PolicyService`); в MVP клиент — CLI
`leash policy deny|allow|list|mode`, позже тот же API у веб-панели.

**Объяснение агенту (D24).** Ядро отвечает процессу только кодом ошибки:
`EPERM` превращается в `Permission denied`, текст к нему не приложить. Maps
читают только BPF-программы, модель видит лишь свой контекст. Поэтому в ядре
лежит `rule_id`, а текст правила хранит leashd.

```
policies (maps) ── что запрещено ──► программы на хуках ──► EPERM / SIGKILL
       │ событие deny с rule_id
       ▼
leashd: rule_id → текст ── unix socket ──► leash hook ──► модель
```

- Адаптер под агента. Claude Code: `PreToolUse` отвечает `deny` с причиной,
  `SessionStart` и `UserPromptSubmit` добавляют правила в контекст,
  `PostToolUse` сообщает о запрете, который сработал в ядре. Hooks навязываются
  через managed settings (`/etc/claude-code/managed-settings.json`), их ставит
  install.sh.
- Сессию hook находит по родителю: он потомок процесса агента, у которого в
  `tracked` уже есть `session_id`.
- Адаптер — слой сотрудничества: агент, который понял правило, не тратит ходы
  на обход. Безопасность от него не зависит, агент без hooks получает только
  запрет ядра.
- Не делаем: вставку текста в запросы к LLM через eBPF. Uprobes только
  читают, а `bpf_probe_write_user` не меняет длину и пишет предупреждение в
  лог ядра. LLM-шлюз через `*_BASE_URL` возможен позже, по opt-in.
- Перед реализацией сверить поля hooks с текущей версией Claude Code.

**Встроенный набор правил** (уровни зрелости `stable` / `incubating`, по
умолчанию `stable` в `audit`):
  - чтение секретов: `~/.ssh`, `.env`, `~/.aws/credentials`, `/var/run/secrets/kubernetes.io`, `~/.config/gcloud`;
  - цепочка эксфильтрации: секрет → egress на неизвестный хост;
  - разрушительные команды: `rm -rf` вне workspace, `git push --force`, `DROP`/`TRUNCATE` через CLI БД;
  - эскалация: `sudo`, setuid-бинарники, `nsenter`, запись в `/etc`;
  - supply chain: `curl | sh`, установка пакетов из неизвестных registries;
  - runaway: N LLM-запросов в минуту, повторяющиеся tool calls;
  - запись вне workspace.

### 3.6 Приватность (D9)

- `content: metadata` (по умолчанию): модель, токены, имена tools + аргументы
  tool calls (с редакцией), размеры. Текст промптов и ответов не экспортируется.
- `content: full`: всё содержимое, через redactor (паттерны ключей и токенов,
  энтропия, настраиваемые regex).
- Расшифровка и парсинг идут на узле в любом режиме, так что бережно обращаться
  с памятью и логами самого агента обязательно.

### 3.7 Выход (D7)

- JSON lines: версионированная схема событий (`schema_version`).
- OTLP: сессия = trace, LLM turn = span, tool call = дочерний span,
  syscall-действия = span events или дочерние spans, alerts = logs.
- Схема событий описывается сразу так, чтобы позже стать gRPC-контрактом
  с control plane.

### 3.8 Развёртывание (D4)

- **Kubernetes:** DaemonSet (Helm chart), обогащение по cgroup id → container → pod.
- **VM/bare metal:** systemd unit, `.deb`/`.rpm`, статический бинарник.
- **Ephemeral sandboxes:** главное ограничение здесь в изоляции.
  - Docker/runc-песочницы и CI-раннеры: сенсор на хосте видит всё.
  - Firecracker/microVM: хост видит только VMM, сенсор нужен **внутри гостя**
    (свой kernel с BTF).
  - gVisor: syscalls обрабатывает Sentry в userspace, eBPF на хосте их не видит.
    Не поддерживаем, документируем.

### 3.9 Идентичность событий и UI (D22)

Цель: при сотне агентов на флоте по любому событию сразу видно, откуда оно.

| Уровень | Источник |
|---|---|
| Хост | leashd: hostname, machine-id, k8s node |
| Контейнер / под | `cgroup_id` → container id → pod и namespace (CRI, k8s informer) |
| Сессия | Присваивается при детекте: корневой tgid + `start_time` корня; наследуется в ядре |
| Тип агента | Бинарник, LLM endpoint, User-Agent в TLS |
| Владелец и контекст | uid → пользователь; cwd корня → репозиторий (git remote); env CI → job |
| Ход агента | Из TLS: запрос к LLM → `tool_use` (3.4) |

- `session_id` (u64) лежит в `tracked_pids` вместо флага, поэтому событие
  выходит из BPF уже с сессией: короткоживущий `sed` привязывается к ней без
  поиска по дереву процессов в userspace. Остальные уровни добавляет enricher.
- UI control plane (после MVP):
  1. флот: активные сессии (хост, агент, пользователь, репозиторий, время
     работы, счётчики, алерты);
  2. сессия: лента по ходам агента, шум свёрнут;
  3. изменённые файлы списком, как в PR (нужна склейка tmp + rename);
  4. дерево процессов для расследования;
  5. управление политиками из сессии или для группы агентов (D19).
- Объём: одна сессия Claude Code дала ~18 тыс. событий за 3 минуты. Поэтому
  на узле: дедупликация, классы шума (system / agent_internal / workspace),
  склейка tmp + rename, сводки по сессии. Наружу уходят значимые события и
  сводки; сырой поток хранится локально ограниченное время и отдаётся по
  запросу.

### 3.10 Перезапуск leashd (D23)

Хуки держатся на `bpf_link`. Без pin ядро отцепляет их, когда закрывается
последний FD, то есть при выходе leashd. Для observe это дыра в данных, для
enforce — fail-open: политики перестают действовать. Поэтому:

- **Что пинится** в `/sys/fs/bpf/leash/` (флаг `-pin`, `""` выключает):
  - `links/<программа>`: все хуки;
  - `maps/<map>`: maps с состоянием (`events`, `drops`, `tracked`,
    `track_comms`, `exit_reported`, `opens_seen`, `llm_endpoints`); на шаге 2
    добавятся `sessions` и `policies`. Буферы на CPU не пинятся.
- **Пока leashd нет**, хуки работают: `tracked` наследуется на fork, политики
  применяются. События копятся в ringbuf, при переполнении их считает `drops`.
- **Старт поверх существующих pins:**
  1. maps открываются по pin, если layout совпадает (`MapSpec.Compatible`).
     Иначе pin заменяется новой map, её состояние теряется, в лог идёт
     предупреждение. Политики (шаг 2) записываются в новые maps до шага 3;
  2. новые программы загружаются и цепляются к тем же maps;
  3. pins links подменяются через `rename` поверх старых. Старый link
     отцепляется в момент замены, до этого работают оба (make-before-break):
     у enforce нет окна, события могут на миг задвоиться. Pins хуков, которых
     в новой версии нет, удаляются.

  Перезапуск и обновление бинарника — одна процедура, без сравнения версий
  программ: `BPF_LINK_UPDATE` для tracing и perf_event links ядро не умеет.
- **Состояние userspace** восстанавливается из maps и `/proc`: classifier
  получает процессы из `tracked` (родители раньше детей), `track_comms`
  приводится к `-track`, адреса в `llm_endpoints`, которые resolver не
  подтвердил при первом обновлении, удаляются.
- **Один leashd на хост:** `flock` на каталоге pins. Второй экземпляр с тем
  же `-pin` не стартует; для отладки рядом со службой нужен `-pin ""`.
- **Удаление:** `leashd -unpin` (при остановленной службе) удаляет каталог,
  хуки отцепляются. systemd unit с `Restart=always`, uninstall вызывает
  `-unpin`. В Kubernetes DaemonSet монтирует `/sys/fs/bpf` как hostPath.
- Проверено на 5.15 и 6.8 (arm64): tp_btf (raw_tracepoint links) и kprobe
  (perf_event links) пинятся и живут после выхода процесса, `rename` поверх
  pin отцепляет старый link. В именах bpffs нельзя использовать точку.

## 4. Этапы

Оценки для соло-разработки, всего 6–8 недель.

### Шаг 0. Фундамент (≈0.5–1 нед)

Цель: цикл «правка → сборка → загрузка в ядро → событие» за секунды; CI проверяет
то же на матрице ядер и архитектур.

**Механизмы ядра (фиксируем на старте):**

| Что | Тип программы | Ядро | Комментарий |
|---|---|---|---|
| exec/fork/exit | `tp_btf/sched_process_*` | 5.5+, обе арх. | trampoline не нужен |
| file open | fentry `security_file_open` → fallback kprobe | x86 5.5+ / arm64 6.4+ | путь уже разрешён, без TOCTOU |
| connect | fentry/kprobe `tcp_connect`, `security_socket_connect` | то же | |
| TLS | uprobe/uretprobe `SSL_*` | любое | шаг 2 |
| enforce | `lsm/*` | x86 5.7+ / arm64 6.4+, `lsm=...,bpf` | в Ubuntu 22.04 по умолчанию выключен |

- Kprobe на `__x64_sys_*`/`__arm64_sys_*` не используем (непереносимо).
- Ringbuf, CO-RE по `/sys/kernel/btf/vmlinux`; `bpf_loop` (5.17) не используем.

**Сборка:** `bpf2go -target amd64,arm64` внутри VM; `vmlinux.h` для каждой
архитектуры и libbpf-заголовки коммитим; сгенерированные `*_bpfel.go`
коммитим, CI проверяет их актуальность. protobuf через `buf`.

**Структура:**
```
cmd/leashd/  cmd/leash/  api/v1/ (proto + сгенерированный код)
bpf/{headers/,common.h,*.bpf.c}
internal/{loader,sensor,session,llm,correlate,policy,export,server}
deploy/{lima,helm,systemd}  test/vm/  docs/  Makefile
```

**Тесты:** unit (без root, на маке тоже); BPF-интеграционные в VM
(`go test -exec sudo`); CI: `vimto` + `ghcr.io/cilium/ci-kernels`
(5.15, 6.1, 6.6, 6.12, stable) + нативные `ubuntu-22.04`, `ubuntu-24.04`,
`ubuntu-24.04-arm`.

**Задачи:**
1. Lima-шаблоны в `deploy/lima/`, две VM, provisioning (clang, llvm, bpftool, Go, buf).
2. Скелет репозитория, `go.mod`, Makefile (`generate`, `build`, `test`, `vmtest`).
3. `vmlinux.h` amd64/arm64, вендоринг libbpf-заголовков.
4. Hello: `tp_btf/sched_process_exec` → ringbuf → `leashd` → gRPC stream → `leash trace`.
5. `leash probe`: BTF, ringbuf, fentry, BPF LSM, `bpf_send_signal`, fanotify, версия ядра.
6. CI (GitHub Actions): lint + unit, проверка генерации, vimto-матрица, arm-раннер.
7. `docs/prior-art.md`: Tetragon, ecapture, AgentSight, Pixie, Falco («берём / избегаем»).

**Критерий:** в обеих VM `sudo leashd` + `leash trace` показывают exec-события;
`leash probe` честно показывает разницу 5.15 и 6.8 (fentry на arm64);
CI зелёный на матрице.

### Шаг 1. Процессы и действия (≈1.5 нед)
- exec/fork/exit, `tracked_pids` и `sessions` с наследованием, file open, connect.
- Сейчас `tracked` хранит флаг (`u8`); заменить на `session_id` и добавить его
  в заголовок события (D22).
- `leash run -- <cmd>` и `leash trace` (gRPC stream).
- Критерий: `leash run -- claude` даёт полное дерево процессов и действий.

### Шаг 2. Динамические политики и enforce (≈2 нед)
- `policies` (HASH_OF_MAPS), запреты: папка (обход по inode), бинарник, CIDR:порт.
- Enforcer: BPF LSM где доступен, иначе SIGKILL; режимы `audit`/`enforce`.
- `PolicyService` + `leash policy …`; атомарная подмена inner map.
- Критерий: при работающем Claude Code `leash policy deny --agent claude
  --read ~/secret` блокирует следующую попытку меньше чем за секунду, без
  перезапуска; на `leash-515` через SIGKILL, на LSM-ядре через `EPERM`.
  `kill -9` leashd и его перезапуск запрет не снимают (D23).

### Шаг 3. Автодетект и TLS (OpenSSL) (≈1.5 нед)
- DNS-кэш, детект по LLM egress, подхват уже существующих потомков, селекторы → agent_id.
- uprobes `SSL_write/SSL_read(_ex)` в `libssl`, вложенный syscall для fd.
- HTTP/1.1 + SSE, адаптеры Anthropic/OpenAI; correlator intent ↔ action.
- Критерий: Python-агент на Agent SDK и Ruby-скрипт с HTTP-клиентом к LLM API
  детектятся сами, без `-track`; `execve` привязаны к `tool_use`.

### Шаг 4. Медленный путь, приватность, экспорт, деплой (≈1.5 нед)
- CEL, stateful-цепочки, fanotify; встроенный набор правил.
- Redactor, режимы приватности; OTLP exporter.
- k8s-обогащение, Helm chart, systemd unit.

### Шаг 5. Hardening и демо (≈1 нед)
- Overhead, матрица ядер, drops в ringbuf, задержка применения правил.
- Демо: оператор ограничивает работающего агента из CLI; prompt injection →
  попытка эксфильтрации заблокирована.

Итого ≈8 недель: верхняя граница D11, запаса нет.

### После MVP
- TLS для Node/Bun (Claude Code), Go, rustls; HTTP/2.
- Веб-панель и control plane (коммерческая часть): UI сессий и правил, флот, хранение.
- Сенсор внутри microVM-песочниц (Firecracker, E2B-подобные).

## 5. Критерии успеха MVP

- Агенты обнаруживаются автоматически, без конфигурации.
- Правило из CLI применяется к работающему агенту меньше чем за секунду, без перезапуска.
- Enforce работает на 5.15 arm64 (SIGKILL) и на ядре с BPF LSM (`EPERM`).
- Таймлайн Python-агента: LLM turn → tool call → syscalls, с привязкой.
- Демо-эксфильтрация блокируется встроенным правилом.
- Overhead: < 2–3% CPU под нагрузкой агента, ~0 для неотслеживаемых процессов.

## 6. Риски

| Риск | Влияние | Митигирование |
|------|---------|---------------|
| HTTP/2 у какого-то SDK | Нет парсинга | Детект и явная пометка в событиях, HTTP/2 после MVP |
| BPF LSM выключен (`lsm=` без `bpf`) на managed K8s | Enforce недоступен | SIGKILL-fallback, документация по включению |
| Потеря событий при всплесках | Дыры в таймлайне | Фильтрация в ядре, метрики drops, размер ringbuf |
| gVisor/microVM | Сенсор на хосте слеп | Сенсор в госте, явный список поддерживаемых окружений |
| Сенсор сам по себе привилегированный и видит секреты | Доверие клиентов | Минимальные capabilities, metadata-only по умолчанию, OSS-аудит |
| SIGKILL вместо `EPERM` (нет BPF LSM) | Агент видит «убит», а не «запрещено» | LSM там, где можно; `audit` перед `enforce`; понятное событие с rule_id |
| Правила по inode устаревают при пересоздании папки | Дыра в запрете | Наблюдение за папками правил, переразрешение, периодическая сверка |
| Агент обходит запрет инструмента | Ложное чувство защиты | Основные правила на ресурсы; в UI инструментальные помечены как обходимые |
| Pins остались после неудачного обновления или удаления пакета | Хуки висят без leashd, ringbuf переполнен | `leashd -unpin` в uninstall; `leash probe` показывает pins без живого leashd |
| (после MVP) Bun-бинарник стрипнут, offsets меняются с версиями | Нет intent для Claude Code | Паттерны + дельты (как AgentSight), проверка arm64 |

## 7. Открытые вопросы (решаем по ходу шагов)

- `leash run`: как CLI регистрирует pid в `leashd` до `exec` (fork → ждём на
  pipe → gRPC `TrackPid` → exec), шаг 1.
- Набор LLM-доменов и формат его конфигурации.
- Нужен ли в MVP минимальный локальный просмотрщик сессий (TUI) для демо.
