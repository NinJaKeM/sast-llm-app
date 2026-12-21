package kz.kaznitu.sast.persistence;

import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface ScanRunRepository extends JpaRepository<ScanRun, String> {

    /** Все прогоны, новые — первыми (без подгрузки находок). */
    List<ScanRun> findAllByOrderByStartedAtDesc();

    /** Прогон вместе с находками одним запросом (для детального отчёта). */
    @EntityGraph(attributePaths = "findings")
    Optional<ScanRun> findWithFindingsById(String id);

    /** Последний успешный прогон того же проекта (кроме текущего) — для baseline/diff. */
    @EntityGraph(attributePaths = "findings")
    Optional<ScanRun> findFirstByProjectPathAndStatusAndIdNotOrderByStartedAtDesc(
            String projectPath, RunStatus status, String id);
}
