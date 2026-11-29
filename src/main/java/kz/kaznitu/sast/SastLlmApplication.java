package kz.kaznitu.sast;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableAsync;

/**
 * Точка входа. Интеллектуальная система анализа и приоритизации технического долга
 * и рисков безопасности в проектах на Spring Boot на основе LLM.
 */
@SpringBootApplication
@EnableAsync
public class SastLlmApplication {

    public static void main(String[] args) {
        SpringApplication.run(SastLlmApplication.class, args);
    }
}
