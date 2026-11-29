package demo;

import org.springframework.web.bind.annotation.*;
import java.io.*;
import java.sql.*;

// ПРИМЕР намеренно уязвимого кода для демонстрации SAST. Не использовать в проде.
@RestController
public class UserController {

    // SAST-004: жёстко заданный секрет
    private static final String apiKey = "sk_live_51H8xWmE_hardcoded_secret_value";

    private final Connection connection;

    public UserController(Connection connection) {
        this.connection = connection;
    }

    @GetMapping("/user")
    public String getUser(@RequestParam String name) throws Exception {
        // SAST-001: SQL-инъекция через конкатенацию
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        return rs.next() ? rs.getString("email") : "not found";
    }

    @GetMapping("/file")
    public String readFile(@RequestParam String name) {
        try {
            // SAST-011: обход пути
            File f = new File("/data/" + name);
            return new String(java.nio.file.Files.readAllBytes(f.toPath()));
        } catch (Exception e) {
            // SAST-102: отладочный вывод
            e.printStackTrace();
            return "error";
        }
    }

    @GetMapping("/stats")
    public String stats() throws Exception {
        String prefix = "SELECT count(*) FROM ";
        Statement st = connection.createStatement();
        // Конкатенация в запросе есть, но только из КОНСТАНТ — пользовательский ввод
        // сюда не дотекает. Сигнатурное правило сработает, но taint пометит как недостижимое.
        return st.executeQuery(prefix + "users").toString();
    }

    // МЕЖПРОЦЕДУРНО: ввод q проходит через buildWhere(...) и попадает в сток внутри runQuery(...).
    @GetMapping("/search")
    public String search(@RequestParam String q) throws Exception {
        return runQuery(buildWhere(q));
    }

    private String buildWhere(String v) {
        return " WHERE name = '" + v + "'"; // taint-through: возвращает значение, производное от параметра
    }

    private String runQuery(String where) throws Exception {
        Statement st = connection.createStatement();
        // SAST-001: сток; where «грязный» межпроцедурно (search → buildWhere → runQuery)
        return st.executeQuery("SELECT * FROM users" + where).toString();
    }

    // САНИТАЙЗЕР: ввод обеззаражен перед стоком — taint НЕ достигает запроса.
    @GetMapping("/safe")
    public String safe(@RequestParam String name) throws Exception {
        String clean = sanitize(name);
        Statement st = connection.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE name = '" + clean + "'").toString();
    }

    private String sanitize(String s) {
        return s.replaceAll("[^a-zA-Z0-9]", ""); // имя метода распознаётся как санитайзер
    }

    @PostMapping("/ping")
    public void ping(@RequestParam String host) throws IOException {
        // SAST-006: инъекция команд ОС
        Runtime.getRuntime().exec("ping -c 1 " + host);
        // TODO: добавить валидацию host  (SAST-100)
    }

    @PostMapping("/load")
    public Object load(@RequestBody byte[] data) throws Exception {
        // SAST-007: небезопасная десериализация
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
        return ois.readObject();
    }
}
