package kz.kaznitu.sast.model;

/**
 * Уровень серьёзности находки. Вес используется движком приоритизации.
 */
public enum Severity {
    INFO(1),
    LOW(2),
    MEDIUM(3),
    HIGH(4),
    CRITICAL(5);

    private final int weight;

    Severity(int weight) {
        this.weight = weight;
    }

    public int weight() {
        return weight;
    }

    /** Безопасный разбор значения, присланного LLM (регистр и пробелы игнорируются). */
    public static Severity fromString(String value, Severity fallback) {
        if (value == null) {
            return fallback;
        }
        try {
            return Severity.valueOf(value.trim().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return fallback;
        }
    }
}
