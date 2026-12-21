package demo;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;

// ПРИМЕР намеренно уязвимого кода для расширенного набора правил (SAST-012 … SAST-019).
// Не использовать в проде.
@RestController
public class AdvancedController {

    private static final Logger log = LoggerFactory.getLogger(AdvancedController.class);

    private final RestTemplate restTemplate = new RestTemplate();
    private final SpelExpressionParser parser = new SpelExpressionParser();
    private final DirContext ldapContext = null;

    // SAST-012: SSRF — URL приходит от пользователя (достижимо)
    @GetMapping("/proxy")
    public String proxy(@RequestParam String url) {
        return restTemplate.getForObject(url, String.class);
    }

    // SSRF через new URL(...).openStream() (достижимо)
    @GetMapping("/fetch")
    public String fetch(@RequestParam String target) throws Exception {
        return new String(new URL(target).openStream().readAllBytes());
    }

    // Безопасный вариант: URL — константа (SAST-012 не должен срабатывать)
    @GetMapping("/health-check")
    public String healthCheck() {
        return restTemplate.getForObject("https://internal.example/health", String.class);
    }

    // SAST-013: открытый редирект — цель из параметра (достижимо)
    @GetMapping("/go")
    public void go(@RequestParam String next, HttpServletResponse response) throws Exception {
        response.sendRedirect(next);
    }

    // SAST-013: Spring-редирект через возвращаемую строку (достижимо)
    @GetMapping("/go2")
    public String go2(@RequestParam String target) {
        return "redirect:" + target;
    }

    // SAST-014: инъекция SpEL-выражения (достижимо)
    @GetMapping("/calc")
    public Object calc(@RequestParam String expr) {
        return parser.parseExpression(expr).getValue();
    }

    // SAST-015: XXE — парсер без запрета DOCTYPE и внешних сущностей
    @GetMapping("/xml")
    public Object parse(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        return factory.newDocumentBuilder()
                .parse(new java.io.ByteArrayInputStream(xml.getBytes()));
    }

    // Безопасный вариант: DOCTYPE отключён (SAST-015 не должен срабатывать)
    @GetMapping("/xml-safe")
    public Object parseSafe(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return factory.newDocumentBuilder()
                .parse(new java.io.ByteArrayInputStream(xml.getBytes()));
    }

    // SAST-016: CORS разрешает все источники
    @CrossOrigin(origins = "*")
    @GetMapping("/cors")
    public String cors() {
        return "ok";
    }

    // SAST-017: LDAP-инъекция (достижимо)
    @GetMapping("/ldap")
    public String findUser(@RequestParam String user) throws Exception {
        ldapContext.search("ou=users,dc=example,dc=com", "(uid=" + user + ")", new SearchControls());
        return "ok";
    }

    // SAST-018: XSS — пользовательский ввод пишется в ответ как есть (достижимо)
    @GetMapping("/hello")
    public void hello(@RequestParam String name, HttpServletResponse response) throws Exception {
        response.getWriter().write("<h1>Hello, " + name + "</h1>");
    }

    // SAST-018: ввод прошёл санитайзер — находка будет, но недостижимая (низкий приоритет)
    @GetMapping("/hello-safe")
    public void helloSafe(@RequestParam String name, HttpServletResponse response) throws Exception {
        response.getWriter().write("<h1>Hello, " + sanitize(name) + "</h1>");
    }

    // SAST-011: обход пути через Paths.get с параметром (достижимо)
    @GetMapping("/read")
    public String read(@RequestParam String p) throws Exception {
        return Files.readString(Paths.get("/data", p));
    }

    // SAST-019: пароль попадает в лог
    @PostMapping("/login")
    public void login(@RequestParam String username, @RequestParam String password) {
        log.info("login attempt user={} password={}", username, password);
    }

    private String sanitize(String s) {
        return s.replaceAll("[^a-zA-Z0-9]", "");
    }
}
