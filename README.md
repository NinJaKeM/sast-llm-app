# SAST-LLM — интеллектуальный анализ Spring Boot на основе LLM

Spring Boot-приложение к исследовательскому проекту
**«Разработка интеллектуальной системы анализа и приоритизации технического долга
и рисков безопасности в проектах на Spring Boot на основе больших языковых моделей»**.

Полный конвейер с веб-панелью, хранением отчётов в БД, асинхронными задачами
и анализом Java по AST:

```
                    ┌──────────────── Веб-панель (dashboard) ────────────────┐
                    │  запуск анализа · список прогонов · отчёт с фильтрами   │
                    └───────────────────────────┬────────────────────────────┘
                                                 │ REST (job API)
Исходники проекта                                ▼
      │                                   [очередь задач, async]
      ▼
[1] Сканеры ──► AST-анализ Java (JavaParser) + taint (достижимость стоков) + конфиги
      │          сырые находки: SQLi, секреты, CSRF, командная инъекция, техдолг …
      ▼
[2] LLM (Claude) ──► уточнение серьёзности, эксплуатируемость,
      │               отсев ложных срабатываний, рекомендации
      ▼
[3] Приоритизация ──► единый балл риска 0..100, сортировка
      │
      ▼
[4] Хранение в БД (H2 + JPA) ──► отчёты доступны по /api/runs
```

## Требования

- JDK 21 (есть в системе);
- Maven **не нужен** — встроенный Maven Wrapper (`mvnw` / `mvnw.cmd`) сам скачает
  Maven и зависимости при первом запуске (нужен интернет);
- БД H2 создаётся автоматически в `./data/` — ничего ставить не надо;
- для режима Claude — переменная окружения `ANTHROPIC_API_KEY`.
  Без ключа приложение автоматически работает в **mock-режиме** (эвристика, без сети);
- **альтернатива** — запуск в Docker (см. раздел «Запуск в Docker»), тогда JDK/Maven не нужны.

## Запуск

Из каталога `sast-llm-app`:

```powershell
.\mvnw.cmd spring-boot:run
```

Откройте **веб-панель**: <http://localhost:8080>

### Режим с Claude

```powershell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
.\mvnw.cmd spring-boot:run
```

Модель по умолчанию — `claude-opus-5-5` (меняется через `SAST_LLM_MODEL`).
Провайдер: `SAST_LLM_PROVIDER` = `auto` (по умолчанию) | `anthropic` | `mock`.

## Запуск в Docker

Нужен только установленный Docker (JDK/Maven внутри образа). Многоэтапная сборка
([Dockerfile](Dockerfile)): этап Maven+JDK 21 собирает fat-jar, финальный образ — лёгкий JRE,
запуск от непривилегированного пользователя, БД H2 в томе `sast-data`.

```powershell
# сборка и запуск (mock-режим)
docker compose up --build
```

С Claude — передайте ключ через окружение:

```powershell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
docker compose up --build
```

Панель — на <http://localhost:8080>. Остановить: `docker compose down`
(данные БД сохраняются в томе; `docker compose down -v` — удалить и их).

Без compose:

```powershell
docker build -t sast-llm-app:0.1.0 .
docker run --rm -p 8080:8080 -e ANTHROPIC_API_KEY=$env:ANTHROPIC_API_KEY sast-llm-app:0.1.0
```

**Анализ своего проекта в контейнере** — смонтируйте его и укажите путь внутри контейнера
(в `docker-compose.yml` есть закомментированная строка для тома `/scan`):

```powershell
docker run --rm -p 8080:8080 -v C:\путь\к\проекту:/scan:ro sast-llm-app:0.1.0
# затем: POST /api/analyze  {"path": "/scan"}
```

## Security gate (CI)

Кроме веб-сервера приложение умеет работать как **разовый сканер с кодом выхода** —
для встраивания в пайплайн. Включается профилем `cli` (веб-сервер выключен, БД в памяти):

```powershell
java -jar target/sast-llm-app-0.1.0.jar --spring.profiles.active=cli --path=src --sast.gate.max-score=70
```

Коды выхода: **0** — находок с `priorityScore ≥ порога` нет (ворота пройдены),
**1** — есть (сборку нужно завалить), **2** — ошибка аргументов. Порог задаётся
`--sast.gate.max-score` (по умолчанию 70), необязательный JSON-отчёт — `--sast.gate.report=out.json`,
отчёт в формате **SARIF** (для GitHub Code Scanning) — `--sast.gate.sarif=results.sarif`
(при сканировании подкаталога добавьте `--sast.gate.uri-prefix=src/`, чтобы пути были
относительны корня репозитория).

В контейнере — тот же образ, профиль `cli`:

```powershell
# разовый прогон через compose-профиль (сканирует исходники проекта)
docker compose --profile gate run --rm gate

# или вручную: смонтировать свой код и проверить
docker run --rm -v C:\путь\к\проекту:/scan:ro -e SAST_LLM_PROVIDER=mock sast-llm-app:0.1.0 `
  --spring.profiles.active=cli --path=/scan --sast.gate.max-score=70
```

**GitHub Actions** — [.github/workflows/sast.yml](.github/workflows/sast.yml): на каждый
push/PR собирает образ и запускает gate в контейнере; находки выше порога валят сборку.
Генерируется **SARIF** и загружается через `github/codeql-action/upload-sarif` — после этого
находки видны на вкладке **Security → Code scanning** и подсвечиваются прямо в diff
пул-реквеста (нужны права `security-events: write`, уже прописаны в workflow).
По умолчанию используется mock-режим (детерминированно, без секретов); для Claude —
`SAST_LLM_PROVIDER=anthropic` и секрет `ANTHROPIC_API_KEY`.

## REST API

| Метод | Путь | Назначение |
|-------|------|------------|
| GET  | `/api/health` | проверка живости |
| POST | `/api/analyze` | поставить в очередь анализ каталога `{"path":"..."}` → `202` + `runId` |
| POST | `/api/analyze/sample` | анализ встроенного уязвимого примера |
| GET  | `/api/runs` | список прогонов |
| GET  | `/api/runs/{id}` | полный отчёт прогона |
| GET  | `/api/runs/{id}/status` | статус (QUEUED/RUNNING/DONE/FAILED) для опроса |

Пример:

```powershell
curl -X POST http://localhost:8080/api/analyze/sample
# -> {"runId":"...","status":"QUEUED","reportUrl":"/api/runs/..."}
curl http://localhost:8080/api/runs/<runId>
```

Консоль БД (для просмотра таблиц `scan_run`, `finding`):
<http://localhost:8080/h2-console>, JDBC URL `jdbc:h2:file:./data/sastdb`, пользователь `sa`.

## Архитектура

| Слой | Класс(ы) | Назначение |
|------|----------|------------|
| Сканеры | `scanner/AstJavaScanner` | анализ Java по AST (JavaParser): вызовы, конструкторы, catch-блоки, аннотации, комментарии |
|  | `scanner/TaintEngine` | межпроцедурный анализ потоков данных + санитайзеры: достижим ли сток из пользовательского ввода |
|  | `scanner/ConfigLineScanner` | построчные правила для `.properties/.yml/.xml` |
|  | `scanner/ProjectScanner`, `scanner/RuleCatalog` | обход проекта и каталог из 16 правил (SQLi, секреты, CSRF, permitAll, командная инъекция, десериализация, слабая крипта, actuator, path traversal + техдолг) |
| LLM | `llm/AnthropicLlmAnalyzer`, `llm/MockLlmAnalyzer` | оценка находок Claude или эвристикой |
| Приоритизация | `prioritization/PrioritizationService` | балл = 0.45·серьёзность + 0.35·эксплуатируемость + 0.20·уверенность; ложные срабатывания ×0.1 |
| Задачи | `core/AnalysisJobRunner` (`@Async`), `core/AnalysisService` | асинхронный прогон: скан → LLM батчами → приоритизация |
| Хранение | `persistence/ScanRun`, `persistence/FindingEntity`, `core/RunService` | отчёты в H2 через JPA |
| API / UI | `api/AnalysisController`, `static/index.html` | REST + веб-панель |

## Почему AST, а не только regex

AST различает **структуру** кода: `createQuery(...)` с конкатенацией строки и переменной —
это SQLi, а `createQuery("SELECT 1")` — нет; `csrf().disable()` находится как вызов метода
`disable` в цепочке `csrf`, а не как совпадение подстроки. Для `.properties/.yml` AST
неприменим — там остаются построчные правила. LLM поверх этого убирает остаточный шум и
расставляет приоритеты.

## Анализ потоков данных (taint)

Для стоков (SQLi, инъекция команд, path traversal, десериализация) `TaintEngine`
отслеживает, доходит ли до них **пользовательский ввод** — **межпроцедурно** и с учётом
**санитайзеров**:

- **источники** — параметры контроллера (`@RequestParam`, `@PathVariable`, `@RequestBody`,
  простые типы в `@RestController`), `HttpServletRequest.getParameter/getHeader/...`;
- **межпроцедурно** — анализ строится по всем файлам проекта сразу (итерация до неподвижной
  точки): если метод возвращает значение, производное от параметра (taint-through), вызов с
  «грязным» аргументом даёт «грязный» результат; а «грязный» аргумент «пачкает» параметр
  внутри вызываемого метода — поэтому сток в `runQuery(...)`, вызванном из контроллера,
  распознаётся достижимым;
- **санитайзеры** — результат метода-санитайзера считается чистым. Распознаются по имени
  (`sanitize*/escape*/clean*/encode*/validate*/…`) и по известным библиотечным функциям
  (Spring `HtmlUtils.htmlEscape`, OWASP `Encode.forHtml`, commons-text `escapeHtml4`, …);
- **вердикт** — поля `reachable` и `dataFlow` («источник → сток»).

Это отличает достижимые уязвимости от безопасных совпадений:

| Пример в `samples` | Правило | Вердикт |
|---|---|---|
| `getUser(name)` — `name` из `@RequestParam` в запрос | SAST-001 | достижимо |
| `stats()` — запрос только из констант | SAST-001 | не достижимо |
| `search(q) → buildWhere(q) → runQuery(...)` — сток в другом методе | SAST-001 | достижимо (межпроцедурно) |
| `safe(name)` — `sanitize(name)` перед запросом | SAST-001 | не достижимо (санитайзер) |

В приоритизации достижимый сток ×1.2, недостижимый ×0.5; результат учитывает и LLM.

## Границы

- Taint **межпроцедурный, но нечувствительный к контексту и к порядку операторов**
  (flow-/context-insensitive); санитайзеры распознаются по имени/библиотеке, а не по семантике.
  Это даёт приближённый, но полезный вердикт; остаточный шум снимает LLM.
- Приложение сканирует локальные пути — предназначено для локального запуска (или контейнера).
- БД H2 файловая (`./data/`), для демо достаточно; в продакшене — PostgreSQL и очередь задач.
