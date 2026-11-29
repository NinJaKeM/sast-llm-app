package kz.kaznitu.sast.scanner;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.CallableDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.comments.Comment;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.CatchClause;
import kz.kaznitu.sast.model.Finding;

import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * Детекторы по AST (JavaParser). Работает над уже разобранным {@link CompilationUnit};
 * вердикт достижимости стоков берётся из межпроцедурного {@link TaintEngine}.
 */
public class AstJavaScanner {

    private static final Pattern SECRET_NAME = Pattern.compile(
            "(?i).*(password|passwd|secret|api[_]?key|apikey|token|private[_]?key).*");

    private static final Set<String> WEAK_ALGORITHMS = Set.of("MD5", "SHA-1", "SHA1", "DES");

    private static final Set<String> QUERY_METHODS = Set.of(
            "createQuery", "createNativeQuery", "executeQuery", "prepareStatement", "query");

    public void scan(CompilationUnit cu, String relative, List<String> lines,
                     TaintEngine engine, List<Finding> out, AtomicInteger counter) {
        detectSqlInjection(cu, relative, lines, out, counter, engine);
        detectCsrfDisabled(cu, relative, lines, out, counter);
        detectPermitAll(cu, relative, lines, out, counter);
        detectHardcodedSecrets(cu, relative, lines, out, counter);
        detectCommandInjection(cu, relative, lines, out, counter, engine);
        detectDeserialization(cu, relative, lines, out, counter, engine);
        detectWeakCrypto(cu, relative, lines, out, counter);
        detectPathTraversal(cu, relative, lines, out, counter, engine);
        detectDebugOutput(cu, relative, lines, out, counter);
        detectDeprecated(cu, relative, lines, out, counter);
        detectCatchBlocks(cu, relative, lines, out, counter);
        detectTodoComments(cu, relative, lines, out, counter);
    }

    // SAST-001: конкатенация строк в SQL-запросе
    private void detectSqlInjection(CompilationUnit cu, String rel, List<String> lines,
                                    List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!QUERY_METHODS.contains(call.getNameAsString())) {
                continue;
            }
            if (call.getArguments().stream().anyMatch(this::isStringConcatenation)) {
                addSink("SAST-001", call, call.getArguments(), rel, lines, out, counter, engine);
            }
        }
    }

    // SAST-002: csrf().disable() / csrf(c -> c.disable())
    private void detectCsrfDisabled(CompilationUnit cu, String rel, List<String> lines,
                                    List<Finding> out, AtomicInteger counter) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!"disable".equals(call.getNameAsString())) {
                continue;
            }
            String scope = call.getScope().map(Node::toString).orElse("").toLowerCase();
            if (scope.contains("csrf")) {
                add("SAST-002", rel, line(call), lines, out, counter);
            }
        }
    }

    // SAST-003: anyRequest().permitAll()
    private void detectPermitAll(CompilationUnit cu, String rel, List<String> lines,
                                 List<Finding> out, AtomicInteger counter) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!"permitAll".equals(call.getNameAsString())) {
                continue;
            }
            String scope = call.getScope().map(Node::toString).orElse("").toLowerCase();
            if (scope.contains("anyrequest")) {
                add("SAST-003", rel, line(call), lines, out, counter);
            }
        }
    }

    // SAST-004: строковый литерал, присвоенный полю/переменной с «секретным» именем
    private void detectHardcodedSecrets(CompilationUnit cu, String rel, List<String> lines,
                                        List<Finding> out, AtomicInteger counter) {
        for (VariableDeclarator vd : cu.findAll(VariableDeclarator.class)) {
            if (SECRET_NAME.matcher(vd.getNameAsString()).matches()) {
                vd.getInitializer()
                        .filter(Expression::isStringLiteralExpr)
                        .filter(e -> e.asStringLiteralExpr().getValue().length() >= 4)
                        .ifPresent(e -> add("SAST-004", rel, line(vd), lines, out, counter));
            }
        }
        for (AssignExpr assign : cu.findAll(AssignExpr.class)) {
            if (SECRET_NAME.matcher(assign.getTarget().toString()).matches()
                    && assign.getValue().isStringLiteralExpr()
                    && assign.getValue().asStringLiteralExpr().getValue().length() >= 4) {
                add("SAST-004", rel, line(assign), lines, out, counter);
            }
        }
    }

    // SAST-006: Runtime.exec / new ProcessBuilder
    private void detectCommandInjection(CompilationUnit cu, String rel, List<String> lines,
                                        List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if ("exec".equals(call.getNameAsString())
                    && call.getScope().map(Node::toString).orElse("").toLowerCase().contains("getruntime")) {
                addSink("SAST-006", call, call.getArguments(), rel, lines, out, counter, engine);
            }
        }
        for (ObjectCreationExpr oce : cu.findAll(ObjectCreationExpr.class)) {
            if ("ProcessBuilder".equals(oce.getType().getNameAsString())) {
                addSink("SAST-006", oce, oce.getArguments(), rel, lines, out, counter, engine);
            }
        }
    }

    // SAST-007: new ObjectInputStream / readObject()
    private void detectDeserialization(CompilationUnit cu, String rel, List<String> lines,
                                       List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (ObjectCreationExpr oce : cu.findAll(ObjectCreationExpr.class)) {
            if ("ObjectInputStream".equals(oce.getType().getNameAsString())) {
                addSink("SAST-007", oce, oce.getArguments(), rel, lines, out, counter, engine);
            }
        }
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if ("readObject".equals(call.getNameAsString())) {
                List<Expression> args = call.getScope().map(s -> List.of(s)).orElse(List.of());
                addSink("SAST-007", call, args, rel, lines, out, counter, engine);
            }
        }
    }

    // SAST-008: getInstance("MD5"/"SHA-1"/"DES") или ".../ECB/..."
    private void detectWeakCrypto(CompilationUnit cu, String rel, List<String> lines,
                                  List<Finding> out, AtomicInteger counter) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!"getInstance".equals(call.getNameAsString()) || call.getArguments().isEmpty()) {
                continue;
            }
            Expression first = call.getArgument(0);
            if (first.isStringLiteralExpr()) {
                String v = first.asStringLiteralExpr().getValue();
                if (WEAK_ALGORITHMS.contains(v.toUpperCase()) || v.toUpperCase().contains("/ECB/")) {
                    add("SAST-008", rel, line(call), lines, out, counter);
                }
            }
        }
    }

    // SAST-011: new File("..." + переменная)
    private void detectPathTraversal(CompilationUnit cu, String rel, List<String> lines,
                                     List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (ObjectCreationExpr oce : cu.findAll(ObjectCreationExpr.class)) {
            if (!"File".equals(oce.getType().getNameAsString())) {
                continue;
            }
            if (oce.getArguments().stream().anyMatch(this::isStringConcatenation)) {
                addSink("SAST-011", oce, oce.getArguments(), rel, lines, out, counter, engine);
            }
        }
    }

    // SAST-102: System.out/err.print* и printStackTrace()
    private void detectDebugOutput(CompilationUnit cu, String rel, List<String> lines,
                                   List<Finding> out, AtomicInteger counter) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            String name = call.getNameAsString();
            if ("printStackTrace".equals(name)) {
                add("SAST-102", rel, line(call), lines, out, counter);
            } else if (name.startsWith("print")) {
                String scope = call.getScope().map(Node::toString).orElse("").toLowerCase();
                if (scope.contains("system.out") || scope.contains("system.err")) {
                    add("SAST-102", rel, line(call), lines, out, counter);
                }
            }
        }
    }

    // SAST-103: аннотация @Deprecated
    private void detectDeprecated(CompilationUnit cu, String rel, List<String> lines,
                                  List<Finding> out, AtomicInteger counter) {
        for (AnnotationExpr ann : cu.findAll(AnnotationExpr.class)) {
            if ("Deprecated".equals(ann.getNameAsString())) {
                add("SAST-103", rel, line(ann), lines, out, counter);
            }
        }
    }

    // SAST-101 (пустой catch) и SAST-104 (широкий перехват Exception/Throwable)
    private void detectCatchBlocks(CompilationUnit cu, String rel, List<String> lines,
                                   List<Finding> out, AtomicInteger counter) {
        for (CatchClause cc : cu.findAll(CatchClause.class)) {
            if (cc.getBody().getStatements().isEmpty()) {
                add("SAST-101", rel, line(cc), lines, out, counter);
            }
            String type = cc.getParameter().getType().asString();
            if ("Exception".equals(type) || "Throwable".equals(type)) {
                add("SAST-104", rel, line(cc), lines, out, counter);
            }
        }
    }

    // SAST-100: TODO/FIXME/HACK/XXX в комментариях
    private void detectTodoComments(CompilationUnit cu, String rel, List<String> lines,
                                    List<Finding> out, AtomicInteger counter) {
        for (Comment c : cu.getAllContainedComments()) {
            String content = c.getContent().toUpperCase();
            if (content.contains("TODO") || content.contains("FIXME")
                    || content.contains("HACK") || content.contains("XXX")) {
                add("SAST-100", rel, line(c), lines, out, counter);
            }
        }
    }

    // --- вспомогательные методы ---

    private boolean isStringConcatenation(Expression arg) {
        for (BinaryExpr be : arg.findAll(BinaryExpr.class)) {
            if (be.getOperator() == BinaryExpr.Operator.PLUS) {
                boolean hasString = !be.findAll(StringLiteralExpr.class).isEmpty();
                boolean hasVariable = !be.findAll(NameExpr.class).isEmpty()
                        || !be.findAll(MethodCallExpr.class).isEmpty()
                        || !be.findAll(FieldAccessExpr.class).isEmpty();
                if (hasString && hasVariable) {
                    return true;
                }
            }
        }
        return false;
    }

    private int line(Node node) {
        return node.getBegin().map(p -> p.line).orElse(0);
    }

    private void add(String ruleId, String rel, int line, List<String> lines,
                     List<Finding> out, AtomicInteger counter) {
        Rule rule = RuleCatalog.byId(ruleId);
        String id = rule.id() + "-" + counter.incrementAndGet();
        out.add(new Finding(id, rule.id(), rule.name(), rule.category(), rule.cwe(),
                rule.severity(), rel, line, snippetAt(lines, line)));
    }

    /** Находка-сток с вердиктом межпроцедурного анализа потоков данных. */
    private void addSink(String ruleId, Node node, List<Expression> args, String rel, List<String> lines,
                         List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        Rule rule = RuleCatalog.byId(ruleId);
        int ln = line(node);
        String id = rule.id() + "-" + counter.incrementAndGet();
        Finding f = new Finding(id, rule.id(), rule.name(), rule.category(), rule.cwe(),
                rule.severity(), rel, ln, snippetAt(lines, ln));

        CallableDeclaration<?> method = node.findAncestor(CallableDeclaration.class).orElse(null);
        String src = (method == null || args == null)
                ? null : engine.reachingSource(args, engine.contextOf(method));
        if (src != null) {
            f.setReachable(true);
            f.setDataFlow(src + " → " + sinkLabel(ruleId));
        } else {
            f.setReachable(false);
        }
        out.add(f);
    }

    private String sinkLabel(String ruleId) {
        return switch (ruleId) {
            case "SAST-001" -> "SQL-запрос";
            case "SAST-006" -> "вызов команды ОС";
            case "SAST-011" -> "new File(...)";
            case "SAST-007" -> "десериализация";
            default -> "сток";
        };
    }

    private String snippetAt(List<String> lines, int line) {
        if (line >= 1 && line <= lines.size()) {
            return lines.get(line - 1).trim();
        }
        return "";
    }
}
