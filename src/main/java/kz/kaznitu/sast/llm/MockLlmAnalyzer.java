package kz.kaznitu.sast.llm;

import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Network-free heuristic analyzer used when no LLM API key is configured,
 * so the demo works fully offline.
 *
 * <p>The logic is intentionally simple: severity comes from the rule,
 * exploitability and confidence are derived from the category and severity,
 * remediation is a template per CWE.</p>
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
                exploit = Math.min(exploit, 15); // technical debt itself is not exploitable
            }
            int confidence = f.getCategory() == Category.SECURITY ? 65 : 75;

            // Take data-flow analysis (taint) into account
            String taintNote = "";
            if (Boolean.TRUE.equals(f.getReachable())) {
                exploit = Math.min(100, exploit + 10);
                confidence = Math.min(100, confidence + 20);
                taintNote = " The sink is reachable from user input (" + f.getDataFlow() + ").";
            } else if (Boolean.FALSE.equals(f.getReachable())) {
                exploit = Math.max(5, exploit - 30);
                confidence = Math.max(10, confidence - 20);
                taintNote = " User input does not reach the sink - likely low risk.";
            }

            String remediation = remediationFor(f.getCwe(), f.getRuleId());
            String rationale = "Heuristic assessment (mock mode): severity from rule "
                    + f.getRuleId() + ", category " + f.getCategory() + "." + taintNote;
            result.put(f.getId(), new LlmAssessment(
                    f.getId(), sev, exploit, confidence, false, rationale, remediation));
        }
        return result;
    }

    private String remediationFor(String cwe, String ruleId) {
        if (cwe == null) {
            return "Pay down the technical debt: refactor this code, remove debug output, add proper error handling.";
        }
        return switch (cwe) {
            case "CWE-89" -> "Use parameterized queries (PreparedStatement / JPA named parameters).";
            case "CWE-352" -> "Do not disable CSRF for stateful endpoints; use tokens / SameSite cookies for stateless APIs.";
            case "CWE-798" -> "Move the secret to environment variables or a secret manager (Vault); remove it from code and VCS configs.";
            case "CWE-78" -> "Avoid OS command execution; if unavoidable, strictly validate input and never interpolate shell syntax.";
            case "CWE-502" -> "Do not deserialize untrusted data; use safe formats (JSON with type filtering).";
            case "CWE-327" -> "Replace with strong algorithms: SHA-256+, AES-GCM instead of ECB/DES/MD5/SHA-1.";
            case "CWE-295" -> "Do not disable certificate verification; use a proper truststore.";
            case "CWE-22" -> "Normalize and validate the path, restrict it to a base directory (canonical path).";
            case "CWE-284", "CWE-200" -> "Restrict access: close unnecessary endpoints, configure role-based authorization.";
            case "CWE-918" -> "Validate URLs against a host/scheme allowlist; block requests to internal networks (metadata, localhost).";
            case "CWE-601" -> "Never take redirect targets directly from input; use an allowlist of relative paths or IDs.";
            case "CWE-917" -> "Do not evaluate user-supplied expressions; use SimpleEvaluationContext or fixed templates.";
            case "CWE-611" -> "Disable DOCTYPE and external entities: disallow-doctype-decl=true, external-general-entities=false, ACCESS_EXTERNAL_DTD=\"\".";
            case "CWE-942" -> "Do not use '*' in CORS for credentialed requests; list trusted origins explicitly.";
            case "CWE-90" -> "Escape LDAP filter special characters (RFC 4515) or use parameterized searches.";
            case "CWE-79" -> "Encode output (HtmlUtils.htmlEscape, OWASP Encoder) before writing to the response; enable CSP.";
            case "CWE-532" -> "Do not log passwords, tokens or personal data; mask values or remove them from messages.";
            default -> "Review this code and apply the OWASP recommendation for " + cwe + ".";
        };
    }
}
