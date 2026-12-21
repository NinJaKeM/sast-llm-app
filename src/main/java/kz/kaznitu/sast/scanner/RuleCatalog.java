package kz.kaznitu.sast.scanner;

import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Severity;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Набор правил SAST, ориентированный на типичные дефекты проектов Spring Boot.
 * Регулярные выражения используются построчным сканером конфигураций
 * ({@link ConfigLineScanner}); Java-код разбирается в AST ({@link AstJavaScanner}),
 * который берёт метаданные правила (id, название, CWE, серьёзность) из этого каталога.
 * Уточнение серьёзности и отсев ложных срабатываний делает LLM-слой.
 */
public final class RuleCatalog {

    private static final String[] JAVA = {"java"};
    private static final String[] CONFIG = {"properties", "yml", "yaml"};
    private static final String[] JAVA_AND_CONFIG = {"java", "properties", "yml", "yaml", "xml"};

    private static final List<Rule> RULES = List.of(
            // --- Безопасность ---
            new Rule("SAST-001", "Возможная SQL-инъекция (конкатенация в запросе)",
                    Category.SECURITY, "CWE-89", Severity.HIGH,
                    Pattern.compile("(createQuery|createNativeQuery|executeQuery|prepareStatement|\\.query)\\s*\\(\\s*\"[^\"]*\"\\s*\\+"),
                    JAVA),

            new Rule("SAST-002", "Отключена защита CSRF",
                    Category.SECURITY, "CWE-352", Severity.HIGH,
                    Pattern.compile("csrf\\s*\\(\\s*\\)\\s*\\.\\s*disable|csrf\\s*\\(\\s*[a-zA-Z]+\\s*->\\s*[a-zA-Z]+\\s*\\.\\s*disable"),
                    JAVA),

            new Rule("SAST-003", "Открытый доступ ко всем запросам (permitAll)",
                    Category.SECURITY, "CWE-284", Severity.MEDIUM,
                    Pattern.compile("anyRequest\\s*\\(\\s*\\)\\s*\\.\\s*permitAll"),
                    JAVA),

            new Rule("SAST-004", "Жёстко заданный секрет/пароль в коде",
                    Category.SECURITY, "CWE-798", Severity.CRITICAL,
                    Pattern.compile("(?i)(password|passwd|secret|api[_-]?key|token|private[_-]?key)\\s*=\\s*\"[^\"]{3,}\""),
                    JAVA),

            new Rule("SAST-005", "Секрет в конфигурации (application.properties/yml)",
                    Category.SECURITY, "CWE-798", Severity.HIGH,
                    // значение непустое, не ${плейсхолдер} и не пустые кавычки
                    Pattern.compile("(?i)(password|secret|api[-_.]?key|private[-_.]?key)\\s*[:=]\\s*(?![\"']?\\$\\{)[\"']?\\S{4,}"),
                    CONFIG),

            new Rule("SAST-006", "Возможная инъекция команд ОС",
                    Category.SECURITY, "CWE-78", Severity.CRITICAL,
                    Pattern.compile("Runtime\\.getRuntime\\(\\)\\.exec|new\\s+ProcessBuilder"),
                    JAVA),

            new Rule("SAST-007", "Небезопасная десериализация",
                    Category.SECURITY, "CWE-502", Severity.HIGH,
                    Pattern.compile("new\\s+ObjectInputStream|\\.readObject\\s*\\("),
                    JAVA),

            new Rule("SAST-008", "Слабый криптоалгоритм (MD5/SHA1/DES/ECB)",
                    Category.SECURITY, "CWE-327", Severity.MEDIUM,
                    Pattern.compile("(?i)(\"MD5\"|\"SHA-?1\"|\"DES\"|/ECB/)"),
                    JAVA),

            new Rule("SAST-009", "Actuator: открыты все эндпоинты наружу",
                    Category.SECURITY, "CWE-200", Severity.MEDIUM,
                    Pattern.compile("(?i)management\\.endpoints\\.web\\.exposure\\.include\\s*[:=]\\s*\\*"),
                    CONFIG),

            new Rule("SAST-010", "Отключена проверка TLS-сертификата",
                    Category.SECURITY, "CWE-295", Severity.HIGH,
                    Pattern.compile("(?i)(TrustAllCerts|setHostnameVerifier\\s*\\(\\s*\\([^)]*\\)\\s*->\\s*true|X509TrustManager)"),
                    JAVA),

            new Rule("SAST-011", "Возможный обход пути (path traversal)",
                    Category.SECURITY, "CWE-22", Severity.MEDIUM,
                    Pattern.compile("new\\s+File\\s*\\(\\s*[^\")]*(request|param|input|name)[^)]*\\)"),
                    JAVA),

            new Rule("SAST-012", "Возможная SSRF (запрос на подконтрольный URL)",
                    Category.SECURITY, "CWE-918", Severity.HIGH,
                    Pattern.compile("new\\s+(URL|URI)\\s*\\(|openConnection\\s*\\(|openStream\\s*\\(|getForObject\\s*\\(|getForEntity\\s*\\(|postForObject\\s*\\(|postForEntity\\s*\\(|\\.exchange\\s*\\(|\\.uri\\s*\\("),
                    JAVA),

            new Rule("SAST-013", "Возможный открытый редирект (open redirect)",
                    Category.SECURITY, "CWE-601", Severity.MEDIUM,
                    Pattern.compile("sendRedirect\\s*\\(|return\\s+\"redirect:\"\\s*\\+|new\\s+RedirectView\\s*\\("),
                    JAVA),

            new Rule("SAST-014", "Возможная инъекция выражения SpEL/EL",
                    Category.SECURITY, "CWE-917", Severity.HIGH,
                    Pattern.compile("parseExpression\\s*\\(|SpelExpressionParser"),
                    JAVA),

            new Rule("SAST-015", "Небезопасная настройка XML-парсера (XXE)",
                    Category.SECURITY, "CWE-611", Severity.HIGH,
                    Pattern.compile("(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\\s*\\.\\s*newInstance\\s*\\("),
                    JAVA),

            new Rule("SAST-016", "Небезопасная конфигурация CORS (разрешены все источники)",
                    Category.SECURITY, "CWE-942", Severity.MEDIUM,
                    Pattern.compile("allowedOrigins?\\s*\\(\\s*\"\\*\"|addAllowedOrigin(Pattern)?\\s*\\(\\s*\"\\*\"|@CrossOrigin"),
                    JAVA),

            new Rule("SAST-017", "Возможная LDAP-инъекция",
                    Category.SECURITY, "CWE-90", Severity.HIGH,
                    Pattern.compile("\\.(search|lookup)\\s*\\("),
                    JAVA),

            new Rule("SAST-018", "Возможная XSS через запись в HTTP-ответ",
                    Category.SECURITY, "CWE-79", Severity.HIGH,
                    Pattern.compile("getWriter\\s*\\(\\s*\\)\\s*\\.\\s*(write|print|println|append)\\s*\\(|getOutputStream\\s*\\(\\s*\\)\\s*\\.\\s*(write|print)\\s*\\("),
                    JAVA),

            new Rule("SAST-019", "Чувствительные данные (пароль/токен) в логах",
                    Category.SECURITY, "CWE-532", Severity.MEDIUM,
                    Pattern.compile("(?i)(log|logger)\\.(trace|debug|info|warn|error)\\s*\\(.*(password|passwd|secret|token|api[_-]?key|creditcard|cardnumber|ssn)"),
                    JAVA),

            // --- Технический долг ---
            new Rule("SAST-100", "Маркер незавершённой работы (TODO/FIXME/HACK)",
                    Category.TECH_DEBT, null, Severity.LOW,
                    Pattern.compile("//\\s*(TODO|FIXME|HACK|XXX)"),
                    JAVA),

            new Rule("SAST-101", "Проглоченное исключение (пустой catch)",
                    Category.TECH_DEBT, null, Severity.MEDIUM,
                    Pattern.compile("catch\\s*\\([^)]*\\)\\s*\\{\\s*\\}"),
                    JAVA),

            new Rule("SAST-102", "Отладочный вывод в консоль",
                    Category.TECH_DEBT, null, Severity.LOW,
                    Pattern.compile("System\\.(out|err)\\.print|printStackTrace\\s*\\("),
                    JAVA),

            new Rule("SAST-103", "Использование устаревшего API (@Deprecated рядом)",
                    Category.TECH_DEBT, null, Severity.LOW,
                    Pattern.compile("@Deprecated"),
                    JAVA),

            new Rule("SAST-104", "Широкий перехват Exception/Throwable",
                    Category.TECH_DEBT, null, Severity.LOW,
                    Pattern.compile("catch\\s*\\(\\s*(Exception|Throwable)\\s+"),
                    JAVA)
    );

    private static final Map<String, Rule> BY_ID =
            RULES.stream().collect(Collectors.toMap(Rule::id, Function.identity()));

    private RuleCatalog() {
    }

    public static List<Rule> rules() {
        return RULES;
    }

    /** Правило по идентификатору (SAST-xxx). Используется AST-детекторами как источник метаданных. */
    public static Rule byId(String id) {
        Rule r = BY_ID.get(id);
        if (r == null) {
            throw new IllegalArgumentException("Нет правила с id " + id);
        }
        return r;
    }
}
