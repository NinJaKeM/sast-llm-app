package kz.kaznitu.sast.api.dto;

import kz.kaznitu.sast.persistence.RunStatus;

import java.time.Instant;

/** Краткая карточка прогона для списка (без находок). */
public record RunSummary(
        String id,
        String projectPath,
        RunStatus status,
        Instant startedAt,
        Instant finishedAt,
        int scannedFiles,
        int totalFindings,
        String llmProvider,
        String llmModel
) {
}
