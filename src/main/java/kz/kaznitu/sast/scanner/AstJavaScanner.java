package kz.kaznitu.sast.scanner;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.CallableDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.comments.Comment;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.CatchClause;
import com.github.javaparser.ast.stmt.ReturnStmt;
import kz.kaznitu.sast.model.Finding;

import java.util.ArrayList;
import java.util.HashSet;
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
            "createQuery", "createNativeQuery", "executeQuery", "prepareStatement", "query",
            "queryForObject", "queryForList", "queryForRowSet", "queryForMap");

    /** Методы HTTP-клиентов, куда попадает URL (SSRF). */
    private static final Set<String> SSRF_METHODS = Set.of(
            "getForObject", "getForEntity", "postForObject", "postForEntity", "postForLocation",
            "exchange", "headForHeaders", "optionsForAllow", "openConnection", "openStream");

    /** Фабрики XML-парсеров, уязвимых к XXE без явной настройки. */
    private static final Set<String> XML_FACTORIES = Set.of(
            "DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory",
            "TransformerFactory", "SchemaFactory");

    /** Признаки защиты от XXE в тексте метода. */
    private static final List<String> XXE_HARDENING = List.of(
            "disallow-doctype-decl", "external-general-entities", "external-parameter-entities",
            "ACCESS_EXTERNAL_DTD", "ACCESS_EXTERNAL_STYLESHEET", "SUPPORT_DTD",
            "setExpandEntityReferences", "setXIncludeAware", "setValidating");

    private static final Set<String> CORS_METHODS = Set.of(
            "allowedOrigins", "allowedOriginPatterns", "addAllowedOrigin",
            "addAllowedOriginPattern", "setAllowedOrigins");

    private static final Set<String> WRITER_METHODS = Set.of("write", "print", "println", "append");

    private static final Set<String> LOG_METHODS = Set.of("trace", "debug", "info", "warn", "error");

    private static final Pattern SENSITIVE_LOG_NAME = Pattern.compile(
            "(?i).*(password|passwd|secret|token|api[_-]?key|apikey|creditcard|cardnumber|ssn).*");

    /** Ключи «правило@файл:строка» для одного прогона сканирования — убирает дубли на одной строке. */
    private Set<String> seen = new HashSet<>();

    public void scan(CompilationUnit cu, String relative, List<String> lines,
                     TaintEngine engine, List<Finding> out, AtomicInteger counter) {
        seen = new HashSet<>();
        detectSqlInjection(cu, relative, lines, out, counter, engine);
        detectCsrfDisabled(cu, relative, lines, out, counter);
        detectPermitAll(cu, relative, lines, out, counter);
        detectHardcodedSecrets(cu, relative, lines, out, counter);
        detectCommandInjection(cu, relative, lines, out, counter, engine);
        detectDeserialization(cu, relative, lines, out, counter, engine);
        detectWeakCrypto(cu, relative, lines, out, counter);
        detectPathTraversal(cu, relative, lines, out, counter, engine);
        detectSsrf(cu, relative, lines, out, counter, engine);
        detectOpenRedirect(cu, relative, lines, out, counter, engine);
        detectExpressionInjection(cu, relative, lines, out, counter, engine);
        detectXxe(cu, relative, lines, out, counter);
        detectCors(cu, relative, lines, out, counter);
        detectLdapInjection(cu, relative, lines, out, counter, engine);
        detectReflectedXss(cu, relative, lines, out, counter, engine);
        detectSensitiveLogging(cu, relative, lines, out, counter);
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

    // SAST-011: new File("..." + переменная), new File(tainted), Paths.get(...), Path.of(...)
    private void detectPathTraversal(CompilationUnit cu, String rel, List<String> lines,
                                     List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (ObjectCreationExpr oce : cu.findAll(ObjectCreationExpr.class)) {
            if (!"File".equals(oce.getType().getNameAsString())) {
                continue;
            }
            List<Expression> args = oce.getArguments();
            if (isSinkCandidate(oce, args, engine)) {
                addSink("SAST-011", oce, args, rel, lines, out, counter, engine);
            }
        }
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            String name = call.getNameAsString();
            if (!"get".equals(name) && !"of".equals(name)) {
                continue;
            }
            String scope = call.getScope().map(Node::toString).orElse("");
            boolean pathFactory = scope.equals("Paths") || scope.equals("Path")
                    || scope.endsWith(".Paths") || scope.endsWith(".Path");
            if (!pathFactory) {
                continue;
            }
            List<Expression> args = call.getArguments();
            if (isSinkCandidate(call, args, engine)) {
                addSink("SAST-011", call, args, rel, lines, out, counter, engine);
            }
        }
    }

    // SAST-012: SSRF — URL/HTTP-клиент получает конкатенацию или пользовательский ввод
    private void detectSsrf(CompilationUnit cu, String rel, List<String> lines,
                            List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            String name = call.getNameAsString();
            if (SSRF_METHODS.contains(name)) {
                List<Expression> args = sinkArgs(call);
                if (isSinkCandidate(call, args, engine)) {
                    addSink("SAST-012", call, args, rel, lines, out, counter, engine);
                }
            } else if ("uri".equals(name) || "baseUrl".equals(name)) {
                String scope = call.getScope().map(Node::toString).orElse("").toLowerCase();
                if (scope.contains("webclient") || scope.contains("restclient")) {
                    List<Expression> args = call.getArguments();
                    if (isSinkCandidate(call, args, engine)) {
                        addSink("SAST-012", call, args, rel, lines, out, counter, engine);
                    }
                }
            } else if ("create".equals(name)) {
                // URI.create(tainted)
                String scope = call.getScope().map(Node::toString).orElse("");
                if (scope.equals("URI") || scope.endsWith(".URI")) {
                    List<Expression> args = call.getArguments();
                    if (isSinkCandidate(call, args, engine)) {
                        addSink("SAST-012", call, args, rel, lines, out, counter, engine);
                    }
                }
            }
        }
        for (ObjectCreationExpr oce : cu.findAll(ObjectCreationExpr.class)) {
            String type = oce.getType().getNameAsString();
            if ("URL".equals(type) || "URI".equals(type)) {
                List<Expression> args = oce.getArguments();
                if (isSinkCandidate(oce, args, engine)) {
                    addSink("SAST-012", oce, args, rel, lines, out, counter, engine);
                }
            }
        }
    }

    // SAST-013: открытый редирект — sendRedirect/RedirectView/return "redirect:" + ввод
    private void detectOpenRedirect(CompilationUnit cu, String rel, List<String> lines,
                                    List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if ("sendRedirect".equals(call.getNameAsString())) {
                List<Expression> args = sinkArgs(call);
                if (isSinkCandidate(call, args, engine)) {
                    addSink("SAST-013", call, args, rel, lines, out, counter, engine);
                }
            }
        }
        for (ObjectCreationExpr oce : cu.findAll(ObjectCreationExpr.class)) {
            if ("RedirectView".equals(oce.getType().getNameAsString())) {
                List<Expression> args = oce.getArguments();
                if (isSinkCandidate(oce, args, engine)) {
                    addSink("SAST-013", oce, args, rel, lines, out, counter, engine);
                }
            }
        }
        for (ReturnStmt ret : cu.findAll(ReturnStmt.class)) {
            if (ret.getExpression().isEmpty()) {
                continue;
            }
            Expression e = ret.getExpression().get();
            if (isRedirectConcat(e)) {
                List<Expression> args = List.of(e);
                if (isSinkCandidate(ret, args, engine)) {
                    addSink("SAST-013", ret, args, rel, lines, out, counter, engine);
                }
            }
        }
    }

    private boolean isRedirectConcat(Expression e) {
        if (e.findAll(BinaryExpr.class).stream()
                .noneMatch(be -> be.getOperator() == BinaryExpr.Operator.PLUS)) {
            return false;
        }
        for (StringLiteralExpr lit : e.findAll(StringLiteralExpr.class)) {
            if (lit.getValue().toLowerCase().startsWith("redirect:")) {
                return true;
            }
        }
        return false;
    }

    // SAST-014: SpEL/EL-инъекция — parseExpression(tainted/конкатенация)
    private void detectExpressionInjection(CompilationUnit cu, String rel, List<String> lines,
                                           List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!"parseExpression".equals(call.getNameAsString())) {
                continue;
            }
            List<Expression> args = sinkArgs(call);
            if (isSinkCandidate(call, args, engine)) {
                addSink("SAST-014", call, args, rel, lines, out, counter, engine);
            }
        }
    }

    // SAST-015: XXE — фабрика XML-парсера без отключающих DOCTYPE/внешние сущности настроек
    private void detectXxe(CompilationUnit cu, String rel, List<String> lines,
                           List<Finding> out, AtomicInteger counter) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!"newInstance".equals(call.getNameAsString()) || call.getScope().isEmpty()) {
                continue;
            }
            String scope = call.getScope().get().toString();
            String simple = scope.substring(scope.lastIndexOf('.') + 1);
            if (!XML_FACTORIES.contains(simple)) {
                continue;
            }
            if (!hasXxeHardening(call, cu)) {
                add("SAST-015", rel, line(call), lines, out, counter);
            }
        }
        // JDOM SAXBuilder — небезопасен по умолчанию
        for (ObjectCreationExpr oce : cu.findAll(ObjectCreationExpr.class)) {
            if (!"SAXBuilder".equals(oce.getType().getNameAsString())) {
                continue;
            }
            if (!hasXxeHardening(oce, cu)) {
                add("SAST-015", rel, line(oce), lines, out, counter);
            }
        }
    }

    private boolean hasXxeHardening(Node node, CompilationUnit cu) {
        CallableDeclaration<?> method = node.findAncestor(CallableDeclaration.class).orElse(null);
        String text = method != null ? method.toString() : cu.toString();
        for (String marker : XXE_HARDENING) {
            if (text.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    // SAST-016: CORS — разрешены все источники
    private void detectCors(CompilationUnit cu, String rel, List<String> lines,
                            List<Finding> out, AtomicInteger counter) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!CORS_METHODS.contains(call.getNameAsString())) {
                continue;
            }
            boolean wildcard = call.getArguments().stream()
                    .anyMatch(a -> a.isStringLiteralExpr() && "*".equals(a.asStringLiteralExpr().getValue()));
            if (wildcard) {
                add("SAST-016", rel, line(call), lines, out, counter);
            }
        }
        for (AnnotationExpr ann : cu.findAll(AnnotationExpr.class)) {
            if (!"CrossOrigin".equals(ann.getNameAsString())) {
                continue;
            }
            boolean wildcard = true; // по умолчанию @CrossOrigin разрешает все источники
            if (ann.isNormalAnnotationExpr()) {
                for (MemberValuePair pair : ann.asNormalAnnotationExpr().getPairs()) {
                    String pname = pair.getNameAsString();
                    if ("origins".equals(pname) || "originPatterns".equals(pname)) {
                        wildcard = pair.getValue().findAll(StringLiteralExpr.class).stream()
                                .anyMatch(lit -> "*".equals(lit.getValue()));
                    }
                }
            } else if (ann.isSingleMemberAnnotationExpr()) {
                wildcard = ann.asSingleMemberAnnotationExpr().getMemberValue()
                        .findAll(StringLiteralExpr.class).stream()
                        .anyMatch(lit -> "*".equals(lit.getValue()));
            }
            if (wildcard) {
                add("SAST-016", rel, line(ann), lines, out, counter);
            }
        }
    }

    // SAST-017: LDAP-инъекция — search/lookup с пользовательским вводом или конкатенацией
    private void detectLdapInjection(CompilationUnit cu, String rel, List<String> lines,
                                     List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            String name = call.getNameAsString();
            if (!"search".equals(name) && !"lookup".equals(name)) {
                continue;
            }
            String scope = call.getScope().map(Node::toString).orElse("").toLowerCase();
            boolean ldapish = scope.contains("context") || scope.contains("ctx")
                    || scope.contains("ldap") || scope.contains("dircontext");
            if (!ldapish) {
                continue;
            }
            List<Expression> args = call.getArguments();
            if (isSinkCandidate(call, args, engine)) {
                addSink("SAST-017", call, args, rel, lines, out, counter, engine);
            }
        }
    }

    // SAST-018: отражённая XSS — запись пользовательского ввода в writer ответа
    private void detectReflectedXss(CompilationUnit cu, String rel, List<String> lines,
                                    List<Finding> out, AtomicInteger counter, TaintEngine engine) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!WRITER_METHODS.contains(call.getNameAsString())) {
                continue;
            }
            String scope = call.getScope().map(Node::toString).orElse("").toLowerCase();
            if (!scope.contains("getwriter") && !scope.contains("getoutputstream")) {
                continue;
            }
            List<Expression> args = call.getArguments();
            if (isSinkCandidate(call, args, engine)) {
                addSink("SAST-018", call, args, rel, lines, out, counter, engine);
            }
        }
    }

    // SAST-019: чувствительные данные (пароль, токен, секрет) в аргументах логгера
    private void detectSensitiveLogging(CompilationUnit cu, String rel, List<String> lines,
                                        List<Finding> out, AtomicInteger counter) {
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!LOG_METHODS.contains(call.getNameAsString())) {
                continue;
            }
            String scope = call.getScope().map(Node::toString).orElse("").toLowerCase();
            boolean loggerScope = scope.equals("log") || scope.equals("logger")
                    || scope.endsWith(".log") || scope.endsWith(".logger");
            if (!loggerScope) {
                continue;
            }
            boolean leaks = false;
            for (Expression arg : call.getArguments()) {
                if (arg.isStringLiteralExpr()) {
                    continue; // текст сообщения не является утечкой значения
                }
                for (NameExpr n : arg.findAll(NameExpr.class)) {
                    if (SENSITIVE_LOG_NAME.matcher(n.getNameAsString()).matches()) {
                        leaks = true;
                        break;
                    }
                }
                if (!leaks) {
                    for (MethodCallExpr inner : arg.findAll(MethodCallExpr.class)) {
                        if (SENSITIVE_LOG_NAME.matcher(inner.getNameAsString()).matches()) {
                            leaks = true;
                            break;
                        }
                    }
                }
                if (leaks) {
                    break;
                }
            }
            if (leaks) {
                add("SAST-019", rel, line(call), lines, out, counter);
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

    /**
     * Кандидат в сток: аргумент содержит конкатенацию строк или до него дотекает
     * пользовательский ввод (по вердикту {@link TaintEngine}).
     */
    private boolean isSinkCandidate(Node node, List<Expression> args, TaintEngine engine) {
        if (args == null || args.isEmpty()) {
            return false;
        }
        if (args.stream().anyMatch(this::isStringConcatenation)) {
            return true;
        }
        if (engine == null) {
            return false;
        }
        CallableDeclaration<?> method = node.findAncestor(CallableDeclaration.class).orElse(null);
        return method != null && engine.reachingSource(args, engine.contextOf(method)) != null;
    }

    /** Аргументы вызова плюс scope (важно для цепочек вида new URL(x).openStream()). */
    private List<Expression> sinkArgs(MethodCallExpr call) {
        List<Expression> args = new ArrayList<>(call.getArguments());
        call.getScope().ifPresent(args::add);
        return args;
    }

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
        if (!seen.add(ruleId + "@" + rel + ":" + line)) {
            return;
        }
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
        if (!seen.add(ruleId + "@" + rel + ":" + ln)) {
            return;
        }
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
            case "SAST-001" -> "SQL query";
            case "SAST-006" -> "OS command execution";
            case "SAST-007" -> "deserialization";
            case "SAST-011" -> "file path";
            case "SAST-012" -> "HTTP request / URL (SSRF)";
            case "SAST-013" -> "redirect";
            case "SAST-014" -> "SpEL expression evaluation";
            case "SAST-017" -> "LDAP query";
            case "SAST-018" -> "HTTP response write (XSS)";
            default -> "sink";
        };
    }

    private String snippetAt(List<String> lines, int line) {
        if (line >= 1 && line <= lines.size()) {
            return lines.get(line - 1).trim();
        }
        return "";
    }
}
