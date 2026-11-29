package kz.kaznitu.sast.persistence;

/** Жизненный цикл задачи анализа. */
public enum RunStatus {
    QUEUED,
    RUNNING,
    DONE,
    FAILED
}
