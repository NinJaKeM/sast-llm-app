package kz.kaznitu.sast.api.dto;

/** Запрос на анализ: абсолютный путь к каталогу проекта на локальном диске. */
public class AnalyzeRequest {
    private String path;

    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }
}
