package kz.kaznitu.sast.api;

import jakarta.servlet.ServletException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.*;

/** Проверяет необязательную защиту API ключом (заголовок X-API-Key). */
class ApiKeyFilterTest {

    private MockHttpServletResponse call(ApiKeyFilter filter, MockHttpServletRequest req, MockFilterChain chain)
            throws ServletException, IOException {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilter(req, resp, chain);
        return resp;
    }

    @Test
    @DisplayName("Если ключ не задан — фильтр пропускает все запросы")
    void emptyKeyAllowsEverything() throws Exception {
        ApiKeyFilter filter = new ApiKeyFilter("");
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/analyze");
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse resp = call(filter, req, chain);

        assertEquals(200, resp.getStatus());
        assertNotNull(chain.getRequest(), "Цепочка должна быть вызвана");
    }

    @Test
    @DisplayName("С заданным ключом /api/** без X-API-Key → 401")
    void missingHeaderRejected() throws Exception {
        ApiKeyFilter filter = new ApiKeyFilter("secret-key");
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/analyze");
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse resp = call(filter, req, chain);

        assertEquals(401, resp.getStatus());
        assertTrue(resp.getContentAsString().contains("X-API-Key"));
        assertNull(chain.getRequest(), "Цепочка не должна вызываться");
    }

    @Test
    @DisplayName("Неверный X-API-Key → 401, верный → пропуск")
    void headerChecked() throws Exception {
        ApiKeyFilter filter = new ApiKeyFilter("secret-key");

        MockHttpServletRequest bad = new MockHttpServletRequest("GET", "/api/runs");
        bad.addHeader("X-API-Key", "wrong");
        MockFilterChain badChain = new MockFilterChain();
        assertEquals(401, call(filter, bad, badChain).getStatus());
        assertNull(badChain.getRequest());

        MockHttpServletRequest good = new MockHttpServletRequest("GET", "/api/runs");
        good.addHeader("X-API-Key", "secret-key");
        MockFilterChain goodChain = new MockFilterChain();
        assertEquals(200, call(filter, good, goodChain).getStatus());
        assertNotNull(goodChain.getRequest());
    }

    @Test
    @DisplayName("/api/health и статические файлы доступны без ключа")
    void publicPathsAllowed() throws Exception {
        ApiKeyFilter filter = new ApiKeyFilter("secret-key");

        MockFilterChain healthChain = new MockFilterChain();
        MockHttpServletRequest health = new MockHttpServletRequest("GET", "/api/health");
        assertEquals(200, call(filter, health, healthChain).getStatus());
        assertNotNull(healthChain.getRequest());

        MockFilterChain uiChain = new MockFilterChain();
        MockHttpServletRequest ui = new MockHttpServletRequest("GET", "/index.html");
        assertEquals(200, call(filter, ui, uiChain).getStatus());
        assertNotNull(uiChain.getRequest());
    }
}
