package kz.kaznitu.sast.scanner;

import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Severity;

import java.util.regex.Pattern;

/**
 * Правило обнаружения. Срабатывает, если строка исходника совпадает с {@link #pattern}.
 *
 * @param id           стабильный идентификатор правила (SAST-xxx)
 * @param name         человекочитаемое название
 * @param category     класс проблемы (безопасность / техдолг)
 * @param cwe          ссылка на CWE (может быть null для техдолга)
 * @param severity     базовая серьёзность
 * @param pattern      регулярное выражение по одной строке
 * @param appliesToExt расширения файлов, к которым применимо правило (null = любые)
 */
public record Rule(
        String id,
        String name,
        Category category,
        String cwe,
        Severity severity,
        Pattern pattern,
        String[] appliesToExt
) {
    public boolean appliesTo(String ext) {
        if (appliesToExt == null) {
            return true;
        }
        for (String e : appliesToExt) {
            if (e.equalsIgnoreCase(ext)) {
                return true;
            }
        }
        return false;
    }
}
