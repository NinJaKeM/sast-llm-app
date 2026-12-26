package kz.kaznitu.sast.scanner;

import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Severity;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * SAST rule catalog focused on typical Spring Boot defects.
 * Regular expressions are used by {@link ConfigLineScanner} for configuration files;
 * Java code is parsed into AST by {@link AstJavaScanner}, which takes rule metadata
 * (id, name, CWE, severity) from this catalog. The LLM layer refines severity and
 * filters false positives.
 */
public final class RuleCatalog {

    private static final String[] JAVA = {"java"};
    private static final String[] CONFIG = {"properties", "yml", "yaml"};
    private static final String[] JAVA_AND_CONFIG = {"java", "properties", "yml", "yaml", "xml"};

    private static final List<Rule> RULES = List.of(
            // --- Security ---
            new Rule("SAST-001", "Possible SQL injection (string concatenation in query)",
                    Category.SECURITY, "CWE-89", Severity.HIGH,
                    Pattern.compile("(createQuery|createNativeQuery|executeQuery|prepareStatement|\\.query)\\s*\\(\\s*\"[^\"]*\"\\s*\\+"),
                    JAVA),

            new Rule("SAST-002", "CSRF protection disabled",
                    Category.SECURITY, "CWE-352", Severity.HIGH,
                    Pattern.compile("csrf\\s*\\(\\s*\\)\\s*\\.\\s*disable|csrf\\s*\\(\\s*[a-zA-Z]+\\s*->\\s*[a-zA-Z]+\\s*\\.\\s*disable"),
                    JAVA),

            new Rule("SAST-003", "Unrestricted access to all requests (permitAll)",
                    Category.SECURITY, "CWE-284", Severity.MEDIUM,
                    Pattern.compile("anyRequest\\s*\\(\\s*\\)\\s*\\.\\s*permitAll"),
                    JAVA),

            new Rule("SAST-004", "Hardcoded secret/password in code",
                    Category.SECURITY, "CWE-798", Severity.CRITICAL,
                    Pattern.compile("(?i)(password|passwd|secret|api[_-]?key|token|private[_-]?key)\\s*=\\s*\"[^\"]{3,}\""),
                    JAVA),

            new Rule("SAST-005", "Secret in configuration file (application.properties/yml)",
                    Category.SECURITY, "CWE-798", Severity.HIGH,
                    // non-empty value, not a ${placeholder} and not empty quotes
                    Pattern.compile("(?i)(password|secret|api[-_.]?key|private[-_.]?key)\\s*[:=]\\s*(?![\"']?\\$\\{)[\"']?\\S{4,}"),
                    CONFIG),

            new Rule("SAST-006", "Possible OS command injection",
                    Category.SECURITY, "CWE-78", Severity.CRITICAL,
                    Pattern.compile("Runtime\\.getRuntime\\(\\)\\.exec|new\\s+ProcessBuilder"),
                    JAVA),

            new Rule("SAST-007", "Insecure deserialization",
                    Category.SECURITY, "CWE-502", Severity.HIGH,
                    Pattern.compile("new\\s+ObjectInputStream|\\.readObject\\s*\\("),
                    JAVA),

            new Rule("SAST-008", "Weak cryptographic algorithm (MD5/SHA1/DES/ECB)",
                    Category.SECURITY, "CWE-327", Severity.MEDIUM,
                    Pattern.compile("(?i)(\"MD5\"|\"SHA-?1\"|\"DES\"|/ECB/)"),
                    JAVA),

            new Rule("SAST-009", "Actuator: all endpoints exposed",
                    Category.SECURITY, "CWE-200", Severity.MEDIUM,
                    Pattern.compile("(?i)management\\.endpoints\\.web\\.exposure\\.include\\s*[:=]\\s*\\*"),
                    CONFIG),

            new Rule("SAST-010", "TLS certificate verification disabled",
                    Category.SECURITY, "CWE-295", Severity.HIGH,
                    Pattern.compile("(?i)(TrustAllCerts|setHostnameVerifier\\s*\\(\\s*\\([^)]*\\)\\s*->\\s*true|X509TrustManager)"),
                    JAVA),

            new Rule("SAST-011", "Possible path traversal",
                    Category.SECURITY, "CWE-22", Severity.MEDIUM,
                    Pattern.compile("new\\s+File\\s*\\(\\s*[^\")]*(request|param|input|name)[^)]*\\)"),
                    JAVA),

            new Rule("SAST-012", "Possible SSRF (request to attacker-controlled URL)",
                    Category.SECURITY, "CWE-918", Severity.HIGH,
                    Pattern.compile("new\\s+(URL|URI)\\s*\\(|openConnection\\s*\\(|openStream\\s*\\(|getForObject\\s*\\(|getForEntity\\s*\\(|postForObject\\s*\\(|postForEntity\\s*\\(|\\.exchange\\s*\\(|\\.uri\\s*\\("),
                    JAVA),

            new Rule("SAST-013", "Possible open redirect",
                    Category.SECURITY, "CWE-601", Severity.MEDIUM,
                    Pattern.compile("sendRedirect\\s*\\(|return\\s+\"redirect:\"\\s*\\+|new\\s+RedirectView\\s*\\("),
                    JAVA),

            new Rule("SAST-014", "Possible SpEL/EL expression injection",
                    Category.SECURITY, "CWE-917", Severity.HIGH,
                    Pattern.compile("parseExpression\\s*\\(|SpelExpressionParser"),
                    JAVA),

            new Rule("SAST-015", "Insecure XML parser configuration (XXE)",
                    Category.SECURITY, "CWE-611", Severity.HIGH,
                    Pattern.compile("(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\\s*\\.\\s*newInstance\\s*\\("),
                    JAVA),

            new Rule("SAST-016", "Insecure CORS configuration (wildcard origins)",
                    Category.SECURITY, "CWE-942", Severity.MEDIUM,
                    Pattern.compile("allowedOrigins?\\s*\\(\\s*\"\\*\"|addAllowedOrigin(Pattern)?\\s*\\(\\s*\"\\*\"|@CrossOrigin"),
                    JAVA),

            new Rule("SAST-017", "Possible LDAP injection",
                    Category.SECURITY, "CWE-90", Severity.HIGH,
                    Pattern.compile("\\.(search|lookup)\\s*\\("),
                    JAVA),

            new Rule("SAST-018", "Possible reflected XSS via HTTP response writer",
                    Category.SECURITY, "CWE-79", Severity.HIGH,
                    Pattern.compile("getWriter\\s*\\(\\s*\\)\\s*\\.\\s*(write|print|println|append)\\s*\\(|getOutputStream\\s*\\(\\s*\\)\\s*\\.\\s*(write|print)\\s*\\("),
                    JAVA),

            new Rule("SAST-019", "Sensitive data (password/token) in logs",
                    Category.SECURITY, "CWE-532", Severity.MEDIUM,
                    Pattern.compile("(?i)(log|logger)\\.(trace|debug|info|warn|error)\\s*\\(.*(password|passwd|secret|token|api[_-]?key|creditcard|cardnumber|ssn)"),
                    JAVA),

            // --- Technical debt ---
            new Rule("SAST-100", "Unfinished work marker (TODO/FIXME/HACK)",
                    Category.TECH_DEBT, null, Severity.LOW,
                    Pattern.compile("//\\s*(TODO|FIXME|HACK|XXX)"),
                    JAVA),

            new Rule("SAST-101", "Swallowed exception (empty catch)",
                    Category.TECH_DEBT, null, Severity.MEDIUM,
                    Pattern.compile("catch\\s*\\([^)]*\\)\\s*\\{\\s*\\}"),
                    JAVA),

            new Rule("SAST-102", "Debug output to console",
                    Category.TECH_DEBT, null, Severity.LOW,
                    Pattern.compile("System\\.(out|err)\\.print|printStackTrace\\s*\\("),
                    JAVA),

            new Rule("SAST-103", "Deprecated API usage (@Deprecated)",
                    Category.TECH_DEBT, null, Severity.LOW,
                    Pattern.compile("@Deprecated"),
                    JAVA),

            new Rule("SAST-104", "Broad Exception/Throwable catch",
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

    /** Look up a rule by id (SAST-xxx). Used by AST detectors as metadata source. */
    public static Rule byId(String id) {
        Rule r = BY_ID.get(id);
        if (r == null) {
            throw new IllegalArgumentException("No rule with id " + id);
        }
        return r;
    }
}
