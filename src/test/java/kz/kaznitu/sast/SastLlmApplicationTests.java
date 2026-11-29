package kz.kaznitu.sast;

import kz.kaznitu.sast.core.AnalysisService;
import kz.kaznitu.sast.llm.LlmAnalyzer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Проверяет, что Spring-контекст приложения поднимается целиком
 * (сканер, LLM-провайдер, приоритизация, JPA/H2) в автономном mock-режиме.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = {
                "sast.llm.provider=mock",
                "spring.datasource.url=jdbc:h2:mem:testdb;DB_CLOSE_DELAY=-1",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.h2.console.enabled=false"
        })
class SastLlmApplicationTests {

    @Autowired
    private LlmAnalyzer llmAnalyzer;

    @Autowired
    private AnalysisService analysisService;

    @Test
    @DisplayName("Контекст приложения загружается")
    void contextLoads() {
        assertNotNull(analysisService);
    }

    @Test
    @DisplayName("Без ANTHROPIC_API_KEY активен автономный mock-провайдер")
    void mockProviderActiveByDefault() {
        assertEquals("mock", llmAnalyzer.providerName());
    }
}
