package kz.kaznitu.sast.llm;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Проверяет OpenAI-совместимый анализатор на локальном HTTP-сервере (без сети):
 * формат запроса, разбор ответа, повтор при 5xx и мягкую деградацию при ошибке.
 */
class OpenAiCompatibleLlmAnalyzerTest {

    private static final String OK_RESPONSE = """
            {"id":"chatcmpl-1","object":"chat.completion","choices":[
              {"index":0,"message":{"role":"assistant","content":
                "[{\\"id\\":\\"f1\\",\\"severity\\":\\"CRITICAL\\",\\"exploitability\\":91,\\"confidence\\":87,\\"falsePositive\\":false,\\"rationale\\":\\"r\\",\\"remediation\\":\\"m\\"}]"
              },"finish_reason":"stop"}
            ]}""";

    private Finding finding() {
        Finding f = new Finding("f1", "SAST-001", "SQLi", Category.SECURITY,
                "CWE-89", Severity.HIGH, "A.java", 10, "stmt.executeQuery(\"SELECT \" + name)");
        f.setReachable(true);
        f.setDataFlow("name → SQL-запрос");
        return f;
    }

    private HttpServer startServer(AtomicInteger counter, AtomicReference<String> capturedBody,
                                   AtomicReference<String> capturedAuth, String responseBody,
                                   int[] statuses) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", (HttpExchange ex) -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (capturedBody != null) {
                capturedBody.set(body);
            }
            if (capturedAuth != null) {
                capturedAuth.set(ex.getRequestHeaders().getFirst("Authorization"));
            }
            int call = counter.getAndIncrement();
            int status = statuses[Math.min(call, statuses.length - 1)];
            byte[] out = (status == 200 ? responseBody : "{\"error\":\"boom\"}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(status, out.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(out);
            }
        });
        server.start();
        return server;
    }

    @Test
    @DisplayName("assess отправляет chat/completions-запрос и разбирает structured-оценки")
    void parsesOpenAiResponse() throws Exception {
        AtomicInteger counter = new AtomicInteger();
        AtomicReference<String> body = new AtomicReference<>();
        AtomicReference<String> auth = new AtomicReference<>();
        HttpServer server = startServer(counter, body, auth, OK_RESPONSE, new int[]{200});
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";
            OpenAiCompatibleLlmAnalyzer analyzer = new OpenAiCompatibleLlmAnalyzer(
                    "openai", base, "sk-test", "test-model", 5, 512);
            assertEquals("openai", analyzer.providerName());
            assertEquals("test-model", analyzer.modelName());
            assertEquals(base + "/chat/completions", analyzer.endpoint());

            Map<String, LlmAssessment> result = analyzer.assess(List.of(finding()));
            assertEquals(1, result.size());
            LlmAssessment a = result.get("f1");
            assertNotNull(a);
            assertEquals(Severity.CRITICAL, a.severity());
            assertEquals(91, a.exploitability());
            assertEquals(87, a.confidence());
            assertEquals("m", a.remediation());

            assertTrue(body.get().contains("\"model\":\"test-model\""));
            assertTrue(body.get().contains("\"messages\""));
            assertTrue(body.get().contains("\"max_tokens\":512"));
            assertTrue(body.get().contains("CWE-89"));
            assertTrue(body.get().contains("\\\"id\\\":\\\"f1\\\""));
            assertEquals("Bearer sk-test", auth.get());
            assertEquals(1, counter.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("При HTTP 5xx выполняется повтор запроса, и результат всё равно разбирается")
    void retriesOnServerError() throws Exception {
        AtomicInteger counter = new AtomicInteger();
        HttpServer server = startServer(counter, null, null, OK_RESPONSE, new int[]{500, 200});
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";
            OpenAiCompatibleLlmAnalyzer analyzer = new OpenAiCompatibleLlmAnalyzer(
                    "openrouter", base, "k", "m", 5, 256);

            Map<String, LlmAssessment> result = analyzer.assess(List.of(finding()));
            assertEquals(1, result.size());
            assertEquals(2, counter.get(), "Ожидались 2 попытки: 500 → повтор → 200");
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("При HTTP 4xx анализатор не падает, а возвращает пустую карту (базовые оценки)")
    void gracefulOnClientError() throws Exception {
        AtomicInteger counter = new AtomicInteger();
        HttpServer server = startServer(counter, null, null, "", new int[]{401});
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";
            OpenAiCompatibleLlmAnalyzer analyzer = new OpenAiCompatibleLlmAnalyzer(
                    "openai", base, "bad-key", "m", 5, 256);

            Map<String, LlmAssessment> result = analyzer.assess(List.of(finding()));
            assertTrue(result.isEmpty());
            assertEquals(1, counter.get(), "На 4xx повторов нет");
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("Пустой список находок не вызывает сеть")
    void emptyFindingsNoRequest() {
        OpenAiCompatibleLlmAnalyzer analyzer = new OpenAiCompatibleLlmAnalyzer(
                "ollama", "http://127.0.0.1:1/v1", "not-needed", "llama3.1", 1, 128);
        assertTrue(analyzer.assess(List.of()).isEmpty());
    }
}
