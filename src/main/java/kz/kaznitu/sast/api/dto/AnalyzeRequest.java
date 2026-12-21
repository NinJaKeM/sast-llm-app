package kz.kaznitu.sast.api.dto;

/**
 * Запрос на анализ.
 *
 * <p>Можно указать одно из двух:</p>
 * <ul>
 *   <li>{@code path} — абсолютный путь к каталогу проекта на локальном диске
 *       (если это ссылка на GitHub-репозиторий, она обрабатывается как {@code url});</li>
 *   <li>{@code url} — ссылка на GitHub-репозиторий
 *       ({@code https://github.com/owner/repo}, {@code .../tree/<branch>[/<subdir>]}).</li>
 * </ul>
 */
public class AnalyzeRequest {
    private String path;
    private String url;

    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }
}
