package kz.kaznitu.sast.llm;

import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Эвристический анализатор без обращения к сети. Используется, когда не задан
 * ANTHROPIC_API_KEY, чтобы демо работало полностью автономно.
 *
 * Логика намеренно простая: серьёзность берётся из правила, эксплуатируемость и
 * уверенность выводятся из класса и серьёзности, рекомендации — шаблонные по CWE.
 */
public class MockLlmAnalyzer implements LlmAnalyzer {

    @Override
    public String providerName() {
        return "mock";
    }

    @Override
    public String modelName() {
        return "heuristic-rules";
    }

    @Override
    public Map<String, LlmAssessment> assess(List<Finding> findings) {
        Map<String, LlmAssessment> result = new HashMap<>();
        for (Finding f : findings) {
            Severity sev = f.getBaseSeverity();
            int exploit = switch (sev) {
                case CRITICAL -> 85;
                case HIGH -> 70;
                case MEDIUM -> 45;
                case LOW -> 20;
                case INFO -> 5;
            };
            if (f.getCategory() == Category.TECH_DEBT) {
                exploit = Math.min(exploit, 15); // техдолг сам по себе не эксплуатируется
            }
            int confidence = f.getCategory() == Category.SECURITY ? 65 : 75;

            // Учитываем анализ потоков данных (taint)
            String taintNote = "";
            if (Boolean.TRUE.equals(f.getReachable())) {
                exploit = Math.min(100, exploit + 10);
                confidence = Math.min(100, confidence + 20);
                taintNote = " Сток достижим из пользовательского ввода (" + f.getDataFlow() + ").";
            } else if (Boolean.FALSE.equals(f.getReachable())) {
                exploit = Math.max(5, exploit - 30);
                confidence = Math.max(10, confidence - 20);
                taintNote = " Пользовательский ввод в сток не прослеживается — вероятно, низкий риск.";
            }

            String remediation = remediationFor(f.getCwe(), f.getRuleId());
            String rationale = "Эвристическая оценка (mock-режим): серьёзность по правилу "
                    + f.getRuleId() + ", класс " + f.getCategory() + "." + taintNote;
            result.put(f.getId(), new LlmAssessment(
                    f.getId(), sev, exploit, confidence, false, rationale, remediation));
        }
        return result;
    }

    private String remediationFor(String cwe, String ruleId) {
        if (cwe == null) {
            return "Устранить технический долг: отрефакторить участок, убрать отладочный код, добавить обработку ошибок.";
        }
        return switch (cwe) {
            case "CWE-89" -> "Использовать параметризованные запросы (PreparedStatement / именованные параметры JPA).";
            case "CWE-352" -> "Не отключать CSRF для stateful-эндпоинтов; при stateless-API использовать токены/SameSite-cookie.";
            case "CWE-798" -> "Вынести секрет в переменные окружения или в менеджер секретов (Vault), убрать из кода и конфигов в VCS.";
            case "CWE-78" -> "Избегать вызова ОС-команд; при необходимости — строгая валидация и запрет shell-интерполяции.";
            case "CWE-502" -> "Не десериализовать недоверенные данные; использовать безопасные форматы (JSON с фильтрацией типов).";
            case "CWE-327" -> "Заменить на стойкие алгоритмы: SHA-256+, AES-GCM вместо ECB/DES/MD5/SHA-1.";
            case "CWE-295" -> "Не отключать проверку сертификатов; использовать корректный truststore.";
            case "CWE-22" -> "Нормализовать и валидировать путь, ограничить базовым каталогом (canonical path).";
            case "CWE-284", "CWE-200" -> "Ограничить доступ: закрыть лишние эндпоинты, настроить авторизацию по ролям.";
            case "CWE-918" -> "Проверять URL по белому списку хостов и схем; запретить запросы во внутреннюю сеть (metadata, localhost).";
            case "CWE-601" -> "Не принимать цель редиректа из ввода напрямую; использовать белый список относительных путей или ID.";
            case "CWE-917" -> "Не вычислять выражения из пользовательского ввода; использовать SimpleEvaluationContext или фиксированные шаблоны.";
            case "CWE-611" -> "Отключить DOCTYPE и внешние сущности: disallow-doctype-decl=true, external-general-entities=false, ACCESS_EXTERNAL_DTD=\"\".";
            case "CWE-942" -> "Не использовать '*' в CORS для credentialed-запросов; перечислить доверенные источники явно.";
            case "CWE-90" -> "Экранировать спецсимволы LDAP-фильтра (RFC 4515) или использовать параметризованные запросы.";
            case "CWE-79" -> "Кодировать вывод (HtmlUtils.htmlEscape, OWASP Encoder) перед записью в ответ; включить CSP.";
            case "CWE-532" -> "Не логировать пароли, токены и персональные данные; маскировать значения или убрать их из сообщения.";
            default -> "Проверить участок и применить рекомендации OWASP для " + cwe + ".";
        };
    }
}
