# SAST-LLM — интеллектуальный анализ Spring Boot на основе LLM

Spring Boot-приложение к исследовательскому проекту
**«Разработка интеллектуальной системы анализа и приоритизации технического долга
и рисков безопасности в проектах на Spring Boot на основе больших языковых моделей»**.

**Кратко:** SAST-анализатор для Spring Boot — 24 правила, межпроцедурный анализ потоков
данных (taint), оценка находок LLM (12 провайдеров или mock-эвристика), единый балл риска
0–100, **англоязычный веб-интерфейс в стиле SonarQube** (Projects · Overview · Issues ·
Rules · Quality Gate), анализ GitHub-репозиториев по URL, baseline/diff, REST API,
CLI security-gate, SARIF 2.1.0, Docker и GitHub Actions.

- Подробная инструкция: [ИНСТРУКЦИЯ.md](ИНСТРУКЦИЯ.md)
- Отчёт о реализации: [ОТЧЁТ_О_РЕАЛИЗАЦИИ.md](ОТЧЁТ_О_РЕАЛИЗАЦИИ.md)
- Переменные окружения: [.env.example](.env.example)

Полный конвейер с веб-панелью, хранением отчётов в БД, асинхронными задачами,
анализом Java по AST и подключаемыми LLM-провайдерами:

```
                    ┌───── Веб-интерфейс (английский, стиль SonarQube) ──────┐
                    │ Projects · Overview · Issues · Rules · Quality Gate     │
                    │ запуск анализа (path / GitHub URL) · фильтры · рейтинги │
                    └───────────────────────────┬────────────────────────────┘
                                                 │ REST (job API)
Исходники проекта                                ▼
      │                                   [очередь задач, async]
      ▼
[1] Сканеры ──► AST-анализ Java (JavaParser) + taint (достижимость стоков) + конфиги
      │          сырые находки: SQLi, SSRF, XSS, SpEL, XXE, LDAP, CORS, секреты,
      │          CSRF, командная инъекция, техдолг … (24 правила)
      ▼
[2] LLM ──► Claude / OpenAI / OpenRouter / DeepSeek / Groq / Gemini / Mistral /
      │     Ollama / LM Studio / vLLM / любой OpenAI-совместимый API
      │     (или автономная эвристика без сети)
      ▼
[3] Приоритизация ──► единый балл риска 0..100, сортировка, baseline/diff, Quality Gate
      │
      ▼
[4] Хранение в БД (H2 + JPA) ──► отчёты доступны по /api/runs, портфель — /api/projects
```

## Требования

- JDK 21 (есть в системе);
- Maven **не нужен** — встроенный Maven Wrapper (`mvnw` / `mvnw.cmd`) сам скачает
  Maven и зависимости при первом запуске (нужен интернет);
- БД H2 создаётся автоматически в `./data/` — ничего ставить не надо;
- для облачного LLM — ключ провайдера в переменной окружения (см. таблицу ниже);
  без ключа приложение автоматически работает в **mock-режиме** (эвристика, без сети);
- для анализа приватных GitHub-репозиториев — токен `GITHUB_TOKEN` (или `GH_TOKEN`);
  для публичных репозиториев токен не нужен, git устанавливать не требуется;
- **альтернатива** — запуск в Docker (см. раздел «Запуск в Docker»), тогда JDK/Maven не нужны.

## Запуск

Из каталога `sast-llm-app`:

```powershell
.\mvnw.cmd spring-boot:run
```

Откройте **веб-панель**: <http://localhost:8080>. Интерфейс — **на английском языке,
в стиле SonarQube**: разделы **Projects** (портфель проектов с Quality Gate, метриками,
рейтингами и техдолгом), **Overview** (дашборд проекта), **Issues** (просмотрщик замечаний
с фильтрами и деталями), **Rules** (24 правила) и **Quality Gate** (условие и статусы).
В поле анализа можно ввести локальный путь или **URL GitHub-репозитория**
(`https://github.com/owner/repo`); есть кнопки **Run sample** (базовый пример, 21 находка)
и **Run advanced sample** (`samples/vulnerable-advanced`, новые правила).

### Анализ GitHub-репозиториев по URL

Поддерживаемые ссылки:

- `https://github.com/owner/repo` (также `www.github.com`, без схемы, `.git`,
  `git@github.com:owner/repo.git`);
- `https://github.com/owner/repo/tree/<branch>` — конкретная ветка или тег;
- `https://github.com/owner/repo/tree/<branch>/<subdir>` — подкаталог репозитория.

Репозиторий скачивается zip-архивом (git не нужен), безопасно распаковывается во
временный каталог (защита от zip-slip, лимиты размера и числа файлов), сканируется и
удаляется после завершения прогона. В отчёте и списке прогонов источником указывается URL.
Для приватных репозиториев задайте `GITHUB_TOKEN` (или `GH_TOKEN`, или `sast.repo.github-token`) —
тогда архив запрашивается через GitHub API. Поддерживается только `github.com`.

```powershell
# REST API: URL можно передать в поле "url" или прямо в "path"
curl -X POST http://localhost:8080/api/analyze -H "Content-Type: application/json" -d '{\"url\":\"https://github.com/owner/repo\"}'
curl -X POST http://localhost:8080/api/analyze -H "Content-Type: application/json" -d '{\"url\":\"https://github.com/owner/repo/tree/main/src\"}'

# CLI security gate по репозиторию
java -jar target/sast-llm-app-0.1.0.jar --spring.profiles.active=cli `
  --repo=https://github.com/owner/repo --sast.gate.max-score=70
```

### Провайдеры LLM

Провайдер выбирается переменной `SAST_LLM_PROVIDER` (или `sast.llm.provider`):

| Провайдер | `SAST_LLM_PROVIDER` | Ключ (env) | Base URL по умолчанию | Модель по умолчанию |
|---|---|---|---|---|
| Автономная эвристика | `mock` | — | — | `heuristic-rules` |
| Anthropic Claude | `anthropic` | `ANTHROPIC_API_KEY` | SDK Anthropic | `claude-opus-5-5` |
| OpenAI | `openai` | `OPENAI_API_KEY` | `https://api.openai.com/v1` | `gpt-4o-mini` |
| OpenRouter | `openrouter` | `OPENROUTER_API_KEY` | `https://openrouter.ai/api/v1` | `openai/gpt-4o-mini` |
| DeepSeek | `deepseek` | `DEEPSEEK_API_KEY` | `https://api.deepseek.com/v1` | `deepseek-chat` |
| Groq | `groq` | `GROQ_API_KEY` | `https://api.groq.com/openai/v1` | `llama-3.3-70b-versatile` |
| Google Gemini | `gemini` | `GEMINI_API_KEY` | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-2.0-flash` |
| Mistral AI | `mistral` | `MISTRAL_API_KEY` | `https://api.mistral.ai/v1` | `mistral-small-latest` |
| Ollama (локально) | `ollama` | не нужен | `http://localhost:11434/v1` | `llama3.1` |
| LM Studio (локально) | `lmstudio` | не нужен | `http://localhost:1234/v1` | `local-model` |
| vLLM (локально) | `vllm` | не нужен | `http://localhost:8000/v1` | `default` |
| Любой OpenAI-совместимый API | `openai-compatible` (псевдонимы `custom`, `compatible`) | `SAST_LLM_API_KEY` | задаётся `SAST_LLM_BASE_URL` | задаётся `SAST_LLM_MODEL` |

Режим `auto` (по умолчанию) выбирает первого провайдера, для которого найден ключ
(Anthropic → OpenAI → OpenRouter → DeepSeek → Groq → Gemini → Mistral), либо
`openai-compatible` при заданных `SAST_LLM_BASE_URL` и ключе, иначе `mock`.

Все OpenAI-совместимые провайдеры используют один анализатор
(`OpenAiCompatibleLlmAnalyzer`: `POST {base-url}/chat/completions`), поэтому подключить
собственный шлюз, корпоративный прокси или новую модель можно без изменения кода.

```powershell
# пример: OpenAI
$env:SAST_LLM_PROVIDER = "openai"
$env:OPENAI_API_KEY = "sk-..."
.\mvnw.cmd spring-boot:run

# пример: локальная Ollama (без ключа и без интернета)
$env:SAST_LLM_PROVIDER = "ollama"
$env:SAST_LLM_MODEL = "llama3.1"        # необязательно
.\mvnw.cmd spring-boot:run

# пример: свой OpenAI-совместимый шлюз
$env:SAST_LLM_PROVIDER = "openai-compatible"
$env:SAST_LLM_BASE_URL = "https://my-gateway.local/v1"
$env:SAST_LLM_API_KEY  = "..."
$env:SAST_LLM_MODEL    = "my-model"
.\mvnw.cmd spring-boot:run
```

Дополнительные настройки: `SAST_LLM_BASE_URL` (переопределить base-url),
`SAST_LLM_API_KEY` (общий ключ), `SAST_LLM_TIMEOUT_SECONDS` (таймаут, по умолчанию 60),
`SAST_LLM_MAX_TOKENS` (лимит токенов ответа, по умолчанию 4096), `SAST_LLM_MODEL`
(пусто — модель провайдера по умолчанию). Если провайдер недоступен или ключ не задан,
анализ не падает: находки остаются с базовой серьёзностью (как в mock-режиме).

## Запуск в Docker

Нужен только установленный Docker (JDK/Maven внутри образа). Многоэтапная сборка
([Dockerfile](Dockerfile)): этап Maven+JDK 21 собирает fat-jar, финальный образ — лёгкий JRE,
запуск от непривилегированного пользователя, БД H2 в томе `sast-data`.

```powershell
# сборка и запуск (mock-режим)
docker compose up --build
```

С LLM — передайте ключ через окружение (compose пробрасывает переменные Anthropic,
OpenAI, OpenRouter, DeepSeek, Groq, Gemini, Mistral, а также `SAST_LLM_*`):

```powershell
$env:SAST_LLM_PROVIDER = "openai"
$env:OPENAI_API_KEY = "sk-..."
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
пул-реквеста. Дополнительно для PR публикуется **комментарий с таблицей находок ≥ порога**
(через `gh pr comment`, если `report.json` сформирован; работает и без Code Scanning).
По умолчанию используется mock-режим (детерминированно, без секретов); для Claude —
`SAST_LLM_PROVIDER=anthropic` и секрет `ANTHROPIC_API_KEY` (аналогично для других провайдеров).

## REST API

| Метод | Путь | Назначение |
|-------|------|------------|
| GET  | `/api/health` | проверка живости |
| POST | `/api/analyze` | поставить в очередь анализ каталога `{"path":"..."}` или GitHub-репозитория `{"url":"https://github.com/owner/repo"}` → `202` + `runId` |
| POST | `/api/analyze/sample` | анализ встроенного уязвимого примера; `?variant=advanced` — расширенный пример |
| GET  | `/api/runs` | список прогонов |
| GET  | `/api/runs/{id}` | полный отчёт прогона |
| GET  | `/api/runs/{id}/status` | статус (QUEUED/RUNNING/DONE/FAILED) для опроса |
| GET  | `/api/rules` | каталог правил обнаружения (id, название, категория, CWE, серьёзность) |
| GET  | `/api/llm/providers` | активный LLM-провайдер и список поддерживаемых провайдеров |
| GET  | `/api/projects` | SonarQube-подобный портфель: последний прогон каждого проекта, метрики, рейтинги A–E, техдолг, Quality Gate |
| GET  | `/api/quality-gate` | порог, условие и статус Quality Gate по всем проектам |

Пример:

```powershell
curl -X POST http://localhost:8080/api/analyze/sample
# -> {"runId":"...","status":"QUEUED","reportUrl":"/api/runs/..."}
curl http://localhost:8080/api/runs/<runId>
curl -X POST "http://localhost:8080/api/analyze/sample?variant=advanced"
curl http://localhost:8080/api/rules
curl http://localhost:8080/api/llm/providers
curl http://localhost:8080/api/projects
curl http://localhost:8080/api/quality-gate

# если включён SAST_API_KEY — добавьте заголовок к запросам /api/** (кроме /api/health):
curl -H "X-API-Key: <ключ>" http://localhost:8080/api/projects
```

Консоль БД (для просмотра таблиц `scan_run`, `finding`) по умолчанию **выключена**;
включить для локальной отладки: `SAST_H2_CONSOLE=true`, затем <http://localhost:8080/h2-console>,
JDBC URL `jdbc:h2:file:./data/sastdb`, пользователь `sa`.

## Безопасность и эксплуатация

- **API-ключ (опционально):** задайте `SAST_API_KEY` — все `/api/**`, кроме `/api/health`,
  потребуют заголовок `X-API-Key` (в веб-панели есть поле «API-ключ»; ключ хранится в
  `localStorage` браузера). Пусто — API открыт (локальное демо).
- **Локальные пути:** `SAST_ALLOW_LOCAL_PATHS=false` запрещает `{"path":"..."}` через API
  (остаются GitHub-URL и встроенные примеры) — рекомендуется для публичного развёртывания.
- **H2-консоль** выключена по умолчанию (`SAST_H2_CONSOLE=true` для отладки).
- **Кэширование UI/API отключено** (`NoStoreFilter`: `Cache-Control: no-store, no-cache,
  must-revalidate`) — после обновления приложения браузер не показывает старую страницу.
- **Пул асинхронных задач:** `core-size=2`, `max-size=4`, `queue-capacity=50`
  (`spring.task.execution.pool.*`), чтобы параллельные прогоны не перегружали сервер.
- **Пример окружения:** [.env.example](.env.example) — скопируйте в `.env` и заполните нужное
  (`docker compose` читает `.env` автоматически).
- **Baseline/diff:** при повторном анализе того же проекта (тот же путь или URL) находки
  сравниваются с предыдущим успешным прогоном: поле `newFinding` (`true`/`false`/`null`)
  и бейдж «новое» в веб-панели (фильтр «только новые»). Сравнение — по `ruleId + file + snippet`.
- **Контекст для LLM:** перед оценкой для каждой находки читаются соседние строки файла
  (±4 строки, до 1200 символов) и передаются в промпт полем `context` (строка находки помечена `>`).

## Архитектура

| Слой | Класс(ы) | Назначение |
|------|----------|------------|
| Сканеры | `scanner/AstJavaScanner` | анализ Java по AST (JavaParser): вызовы, конструкторы, catch-блоки, аннотации, комментарии |
|  | `scanner/TaintEngine` | межпроцедурный анализ потоков данных + санитайзеры: достижим ли сток из пользовательского ввода |
|  | `scanner/ConfigLineScanner` | построчные правила для `.properties/.yml/.xml` |
|  | `scanner/ProjectScanner`, `scanner/RuleCatalog` | обход проекта и каталог из **24 правил** (19 безопасность + 5 техдолг) |
| LLM | `llm/AnthropicLlmAnalyzer`, `llm/OpenAiCompatibleLlmAnalyzer`, `llm/MockLlmAnalyzer`, `llm/LlmProvider`, `llm/LlmSupport`, `llm/LlmConfig` | выбор провайдера (Claude / любой OpenAI-совместимый API / mock), общий промпт и разбор JSON-ответа |
| Приоритизация | `prioritization/PrioritizationService` | балл = 0.45·серьёзность + 0.35·эксплуатируемость + 0.20·уверенность; ложные срабатывания ×0.1 |
| Задачи | `core/AnalysisJobRunner` (`@Async`), `core/AnalysisService` | асинхронный прогон: скан → LLM батчами → приоритизация (локальный каталог или GitHub-репозиторий) |
| Репозитории | `repo/GitHubRepoFetcher` | разбор GitHub-ссылки, загрузка zip-архива (API/токен), безопасная распаковка во временный каталог |
| Хранение | `persistence/ScanRun`, `persistence/FindingEntity`, `core/RunService` | отчёты в H2 через JPA, baseline/diff с предыдущим прогоном, агрегация метрик проектов и рейтингов |
| Контекст | `core/CodeContextReader` | соседние строки файла вокруг находки для промпта LLM |
| API / UI | `api/AnalysisController`, `api/MetaController`, `api/ProjectController`, `api/ApiKeyFilter`, `static/index.html` | REST + опциональный API-ключ + англоязычный SonarQube-подобный интерфейс |

## Каталог правил (24)

**Безопасность (19):** SAST-001 SQL-инъекция; SAST-002 отключённый CSRF; SAST-003 `permitAll`;
SAST-004 секрет в коде; SAST-005 секрет в конфиге; SAST-006 инъекция команд ОС;
SAST-007 небезопасная десериализация; SAST-008 слабая криптография; SAST-009 открытый Actuator;
SAST-010 отключённая проверка TLS; SAST-011 path traversal (`new File`, `Paths.get`/`Path.of`);
**SAST-012 SSRF** (CWE-918); **SAST-013 open redirect** (CWE-601);
**SAST-014 инъекция SpEL/EL** (CWE-917); **SAST-015 XXE** (CWE-611);
**SAST-016 небезопасный CORS** (CWE-942); **SAST-017 LDAP-инъекция** (CWE-90);
**SAST-018 отражённая XSS через writer ответа** (CWE-79);
**SAST-019 чувствительные данные в логах** (CWE-532).

**Технический долг (5):** SAST-100 TODO/FIXME/HACK; SAST-101 пустой catch;
SAST-102 отладочный вывод; SAST-103 `@Deprecated`; SAST-104 широкий `catch (Exception)`.

Для стоков SAST-001, 006, 007, 011, 012, 013, 014, 017, 018 работает taint-анализ
(`reachable` / `dataFlow`). В расширенном примере `samples/vulnerable-advanced` показаны
достижимые и безопасные варианты новых правил.

## Почему AST, а не только regex

AST различает **структуру** кода: `createQuery(...)` с конкатенацией строки и переменной —
это SQLi, а `createQuery("SELECT 1")` — нет; `csrf().disable()` находится как вызов метода
`disable` в цепочке `csrf`, а не как совпадение подстроки. Для `.properties/.yml/.xml` и
`.yml` AST неприменим — там остаются построчные правила. LLM поверх этого убирает остаточный
шум и расставляет приоритеты.

## Анализ потоков данных (taint)

Для стоков (SQLi, инъекция команд, path traversal, десериализация, SSRF, open redirect,
SpEL, LDAP, XSS) `TaintEngine` отслеживает, доходит ли до них **пользовательский ввод** —
**межпроцедурно** и с учётом **санитайзеров**:

- **источники** — параметры контроллера (`@RequestParam`, `@PathVariable`, `@RequestBody`,
  `@RequestHeader`, `@CookieValue`, `@RequestPart`, `MultipartFile`, простые типы в
  `@RestController`), `HttpServletRequest.getParameter/getHeader/...`, `MultipartFile.getOriginalFilename/...`;
- **межпроцедурно** — анализ строится по всем файлам проекта сразу (итерация до неподвижной
  точки): если метод возвращает значение, производное от параметра (taint-through), вызов с
  «грязным» аргументом даёт «грязный» результат; а «грязный» аргумент «пачкает» параметр
  внутри вызываемого метода — поэтому сток в `runQuery(...)`, вызванном из контроллера,
  распознаётся достижимым;
- **санитайзеры** — результат метода-санитайзера считается чистым. Распознаются по имени
  (`sanitize*/escape*/clean*/encode*/validate*/…`) и по известным библиотечным функциям
  (Spring `HtmlUtils.htmlEscape`, OWASP `Encode.forHtml`, commons-text `escapeHtml4`, `escapeXml10`, …);
- **вердикт** — поля `reachable` и `dataFlow` («источник → сток»).

Это отличает достижимые уязвимости от безопасных совпадений:

| Пример в `samples` | Правило | Вердикт |
|---|---|---|
| `getUser(name)` — `name` из `@RequestParam` в запрос | SAST-001 | достижимо |
| `stats()` — запрос только из констант | SAST-001 | не достижимо |
| `search(q) → buildWhere(q) → runQuery(...)` — сток в другом методе | SAST-001 | достижимо (межпроцедурно) |
| `safe(name)` — `sanitize(name)` перед запросом | SAST-001 | не достижимо (санитайзер) |
| `/proxy` `restTemplate.getForObject(url, ...)` | SAST-012 | достижимо |
| `/health-check` — запрос по константному URL | SAST-012 | правило не срабатывает |
| `/hello-safe` — вывод в ответ через `sanitize(name)` | SAST-018 | не достижимо (санитайзер) |

В приоритизации достижимый сток ×1.2, недостижимый ×0.5; результат учитывает и LLM.

## Тесты

`./mvnw test` — **81 автоматизированный тест** в 17 классах JUnit 5, все проходят:

- `PrioritizationServiceTest` (6) — формула балла, taint, ложные срабатывания, ранги;
- `MockLlmAnalyzerTest` (5) — эвристические оценки mock-режима;
- `RuleCatalogTest` (5) — 24 правила (19+5), CWE новых правил, уникальность id;
- `ScannerPipelineTest` (3) — базовый пример (3 файла, 21 находка), taint для SQLi;
- `AdvancedScannerTest` (8) — новые правила SAST-011…SAST-019 и taint на `samples/vulnerable-advanced`;
- `LlmSupportTest` (4) — экранирование промпта, выделение JSON, разбор и дефолты оценок;
- `OpenAiCompatibleLlmAnalyzerTest` (4) — запрос `chat/completions`, разбор ответа, повтор при 5xx, 4xx;
- `LlmConfigTest` (9) — выбор провайдера (auto/mock/openai/anthropic/ollama/openai-compatible), фолбэки;
- `MetaControllerTest` (2) — `/api/rules` и `/api/llm/providers`;
- `ProjectSummaryTest` (2) — агрегация проектов: метрики, рейтинги A–E, техдолг, Quality Gate, `/api/projects` и `/api/quality-gate`;
- `NoStoreFilterTest` (1) — заголовки `Cache-Control: no-store` для UI/API (защита от устаревшей кэшированной страницы);
- `GitHubRepoFetcherTest` (9) — разбор GitHub-ссылок (ветка/подкаталог/`git@`), zip-slip,
  лимиты распаковки, загрузка через локальный HTTP-сервер (web/API-режимы, редиректы, 404);
- `AnalysisControllerTest` (11) — `POST /api/analyze` (path/url/ветка/ошибки/403 при запрете
  локальных путей), встроенные примеры, health, список прогонов;
- `ApiKeyFilterTest` (4) — опциональный `X-API-Key`, публичные пути `/api/health` и UI;
- `CodeContextReaderTest` (4) — окно строк вокруг находки, границы файла, лимит, защита от `../`;
- `BaselineDiffTest` (2) — первый прогон без baseline, новые/старые находки при повторе;
- `SastLlmApplicationTests` (2) — подъём Spring-контекста в mock-режиме.

## Границы

- Taint **межпроцедурный, но нечувствительный к контексту и к порядку операторов**
  (flow-/context-insensitive); санитайзеры распознаются по имени/библиотеке, а не по семантике.
  Это даёт приближённый, но полезный вердикт; остаточный шум снимает LLM.
- Правила SAST-012…SAST-019 — эвристические (по именам методов/аннотаций и taint), возможны
  ложные срабатывания на нестандартных обёртках; для продакшена нужен полноценный data-flow.
- Приложение сканирует локальные пути и GitHub-репозитории — предназначено для локального
  запуска (или контейнера). Поддерживается только `github.com` (не GitLab/Bitbucket).
  Для публичного развёртывания включите `SAST_API_KEY` и `SAST_ALLOW_LOCAL_PATHS=false`.
- БД H2 файловая (`./data/`), для демо достаточно; в продакшене — PostgreSQL и внешняя очередь.
