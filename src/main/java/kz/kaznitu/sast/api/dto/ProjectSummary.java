package kz.kaznitu.sast.api.dto;

import kz.kaznitu.sast.persistence.RunStatus;

import java.time.Instant;
import java.util.Map;

/**
 * SonarQube-style project overview: aggregated metrics of the latest analysis
 * of a project (local path or GitHub URL).
 */
public record ProjectSummary(
        String key,
        String name,
        String projectPath,
        String lastRunId,
        RunStatus status,
        Instant lastAnalysisAt,
        int scannedFiles,
        int totalFindings,
        Map<String, Long> bySeverity,
        Map<String, Long> byCategory,
        int newFindings,
        int vulnerabilities,
        int codeSmells,
        int debtMinutes,
        String securityRating,
        String maintainabilityRating,
        String qualityGateStatus,
        int blockingFindings,
        double threshold,
        String llmProvider,
        String llmModel
) {
}
