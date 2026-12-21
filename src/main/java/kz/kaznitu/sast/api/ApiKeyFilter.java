package kz.kaznitu.sast.api;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Необязательная защита REST API ключом.
 *
 * <p>Если задана настройка {@code sast.api-key} (переменная {@code SAST_API_KEY}),
 * все запросы к {@code /api/**}, кроме {@code /api/health}, должны содержать заголовок
 * {@code X-API-Key} с этим ключом. Если ключ не задан (значение по умолчанию),
 * фильтр ничего не ограничивает — режим локального демо.</p>
 */
@Component
public class ApiKeyFilter extends OncePerRequestFilter {

    private final String apiKey;

    public ApiKeyFilter(@Value("${sast.api-key:}") String apiKey) {
        this.apiKey = apiKey == null ? "" : apiKey.trim();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (apiKey.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }
        String path = request.getRequestURI();
        boolean protectedPath = path != null && path.startsWith("/api/") && !path.equals("/api/health");
        if (!protectedPath || "OPTIONS".equalsIgnoreCase(request.getMethod())) {
            filterChain.doFilter(request, response);
            return;
        }
        String provided = request.getHeader("X-API-Key");
        if (provided != null && constantTimeEquals(apiKey, provided.trim())) {
            filterChain.doFilter(request, response);
            return;
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json;charset=UTF-8");
        response.getOutputStream().write(
                "{\"error\":\"Неверный или отсутствующий API-ключ (заголовок X-API-Key).\"}"
                        .getBytes(StandardCharsets.UTF_8));
    }

    private static boolean constantTimeEquals(String a, String b) {
        return java.security.MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
