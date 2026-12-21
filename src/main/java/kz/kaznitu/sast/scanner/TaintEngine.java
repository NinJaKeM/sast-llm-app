package kz.kaznitu.sast.scanner;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.CallableDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.ConditionalExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.stmt.ReturnStmt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Межпроцедурный анализ потоков данных (taint) с распознаванием санитайзеров.
 *
 * Работает над всеми разобранными файлами проекта сразу. По сравнению с
 * внутрипроцедурным анализом учитывает:
 * <ul>
 *   <li><b>передачу через вызовы</b>: если метод возвращает значение, производное от
 *       своего параметра (taint-through), то вызов такого метода с «грязным» аргументом
 *       тоже даёт «грязный» результат; а если в метод передают «грязный» аргумент —
 *       соответствующий параметр внутри него тоже становится «грязным»;</li>
 *   <li><b>санитайзеры</b>: результат вызова метода-санитайзера считается чистым,
 *       даже если аргумент был «грязным».</li>
 * </ul>
 *
 * Анализ приближённый (нечувствительный к порядку операторов и к контексту вызова),
 * сходится итерацией до неподвижной точки. Остаточный шум снимает LLM.
 */
public class TaintEngine {

    /** Имя метода-санитайзера (эвристика): sanitize*, escape*, clean*, encode*, validate*, … */
    private static final Pattern SANITIZER_NAME = Pattern.compile(
            "(?i)^(sanitize|escape|clean|encode|validate|whitelist|strip|filter|neutralize).*");

    /** Известные библиотечные санитайзеры (Spring HtmlUtils, OWASP Encoder, commons-text). */
    private static final Set<String> KNOWN_SANITIZERS = Set.of(
            "htmlEscape", "escapeHtml", "escapeHtml4", "escapeXml", "escapeXml10", "escapeXml11",
            "escapeSql", "escapeJava", "escapeEcmaScript", "escapeCsv", "escapeUrl",
            "encodeForHTML", "encodeForHTMLAttribute", "encodeForSQL", "encodeForJavaScript",
            "encodeForURL", "encodeForXML", "encodeForXMLAttribute", "encodeForLDAP", "encodeForDN",
            "forHtml", "forHtmlContent", "forHtmlAttribute", "forSql", "forJavaScript", "forUriComponent");

    private static final Set<String> SERVLET_SOURCES = Set.of(
            "getParameter", "getParameterValues", "getHeader", "getHeaders", "getQueryString", "getCookies",
            "getInputStream", "getReader", "getPathInfo", "getRequestURI", "getRequestURL",
            "getOriginalFilename", "getSubmittedFileName", "getParts", "getPart");

    /** Типы параметров-обработчиков, значения которых приходят от пользователя (загрузка файлов и т.п.). */
    private static final Set<String> WEB_PARAM_TYPES = Set.of(
            "MultipartFile", "Part", "HttpServletRequest", "ServletRequest",
            "org.springframework.web.multipart.MultipartFile");

    private static final Set<String> WEB_BINDING = Set.of(
            "RequestParam", "PathVariable", "RequestBody", "RequestHeader",
            "CookieValue", "ModelAttribute", "RequestPart");

    /** Аннотации методов-обработчиков запросов (точка входа пользовательского ввода). */
    private static final Set<String> MAPPING = Set.of(
            "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping");

    private static final Set<String> SIMPLE_TYPES = Set.of(
            "String", "CharSequence", "byte[]", "int", "long", "short", "double", "float",
            "boolean", "char", "Integer", "Long", "Short", "Double", "Float", "Boolean", "Character");

    /** Taint-контекст метода: «грязные» переменные и их первоисточники. */
    public static final class Ctx {
        final Set<String> vars;
        final Map<String, String> root;

        Ctx(Set<String> vars, Map<String, String> root) {
            this.vars = vars;
            this.root = root;
        }
    }

    private final Map<String, List<MethodDeclaration>> byKey = new HashMap<>();
    private final Set<String> taintThrough = new HashSet<>();   // ключ метода → возвращает «грязное»
    private final Set<String> taintedParams = new HashSet<>();  // "ключ#индекс" параметра, получающего «грязное»
    private final Map<CallableDeclaration<?>, Ctx> contexts = new IdentityHashMap<>();

    public TaintEngine(List<CompilationUnit> units) {
        for (CompilationUnit cu : units) {
            for (MethodDeclaration m : cu.findAll(MethodDeclaration.class)) {
                byKey.computeIfAbsent(key(m.getNameAsString(), m.getParameters().size()),
                        k -> new ArrayList<>()).add(m);
            }
        }
        fixpoint();
    }

    /** Taint-контекст метода (для оценки стоков). */
    public Ctx contextOf(CallableDeclaration<?> method) {
        Ctx c = contexts.get(method);
        return c != null ? c : buildContext(method);
    }

    /** Описание первоисточника, если в один из аргументов стока дотекает «грязное», иначе null. */
    public String reachingSource(List<Expression> sinkArgs, Ctx ctx) {
        for (Expression arg : sinkArgs) {
            String s = taintSource(arg, ctx);
            if (s != null) {
                return s;
            }
        }
        return null;
    }

    // --- межпроцедурная неподвижная точка ---

    private void fixpoint() {
        boolean changed = true;
        int guard = 0;
        while (changed && guard++ < 50) {
            changed = false;
            for (List<MethodDeclaration> list : byKey.values()) {
                for (MethodDeclaration m : list) {
                    Ctx ctx = buildContext(m);
                    contexts.put(m, ctx);

                    String mk = key(m.getNameAsString(), m.getParameters().size());
                    if (returnsTainted(m, ctx) && taintThrough.add(mk)) {
                        changed = true;
                    }
                    // распространяем «грязь» на параметры вызываемых методов
                    for (MethodCallExpr call : m.findAll(MethodCallExpr.class)) {
                        String ck = key(call.getNameAsString(), call.getArguments().size());
                        if (!byKey.containsKey(ck)) {
                            continue;
                        }
                        for (int i = 0; i < call.getArguments().size(); i++) {
                            if (taintSource(call.getArgument(i), ctx) != null && taintedParams.add(ck + "#" + i)) {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        // финальные контексты со сошедшимися множествами
        for (List<MethodDeclaration> list : byKey.values()) {
            for (MethodDeclaration m : list) {
                contexts.put(m, buildContext(m));
            }
        }
    }

    private Ctx buildContext(CallableDeclaration<?> m) {
        Set<String> tainted = new HashSet<>();
        Map<String, String> root = new HashMap<>();
        boolean handler = isHandler(m);
        String mk = key(m.getNameAsString(), m.getParameters().size());

        int idx = 0;
        for (Parameter p : m.getParameters()) {
            String src = webSource(p, handler);
            if (src == null && taintedParams.contains(mk + "#" + idx)) {
                src = "параметр " + p.getNameAsString() + " (через вызов, межпроцедурно)";
            }
            if (src != null) {
                tainted.add(p.getNameAsString());
                root.put(p.getNameAsString(), src);
            }
            idx++;
        }

        boolean changed = true;
        while (changed) {
            changed = false;
            Ctx ctx = new Ctx(tainted, root);
            for (VariableDeclarator vd : m.findAll(VariableDeclarator.class)) {
                if (tainted.contains(vd.getNameAsString()) || vd.getInitializer().isEmpty()) {
                    continue;
                }
                String s = taintSource(vd.getInitializer().get(), ctx);
                if (s != null) {
                    tainted.add(vd.getNameAsString());
                    root.put(vd.getNameAsString(), s);
                    changed = true;
                }
            }
            for (AssignExpr a : m.findAll(AssignExpr.class)) {
                if (!a.getTarget().isNameExpr()) {
                    continue;
                }
                String n = a.getTarget().asNameExpr().getNameAsString();
                if (tainted.contains(n)) {
                    continue;
                }
                String s = taintSource(a.getValue(), ctx);
                if (s != null) {
                    tainted.add(n);
                    root.put(n, s);
                    changed = true;
                }
            }
        }
        return new Ctx(tainted, root);
    }

    private boolean returnsTainted(MethodDeclaration m, Ctx ctx) {
        for (ReturnStmt r : m.findAll(ReturnStmt.class)) {
            if (r.getExpression().isPresent() && taintSource(r.getExpression().get(), ctx) != null) {
                return true;
            }
        }
        return false;
    }

    // --- структурно-аккуратная оценка «загрязнённости» выражения ---

    private String taintSource(Expression e, Ctx ctx) {
        if (e == null) {
            return null;
        }
        if (e.isNameExpr()) {
            String n = e.asNameExpr().getNameAsString();
            return ctx.vars.contains(n) ? ctx.root.getOrDefault(n, "пользовательский ввод") : null;
        }
        if (e.isStringLiteralExpr()) {
            return null;
        }
        if (e.isBinaryExpr()) {
            BinaryExpr b = e.asBinaryExpr();
            String s = taintSource(b.getLeft(), ctx);
            return s != null ? s : taintSource(b.getRight(), ctx);
        }
        if (e.isEnclosedExpr()) {
            return taintSource(e.asEnclosedExpr().getInner(), ctx);
        }
        if (e.isCastExpr()) {
            return taintSource(e.asCastExpr().getExpression(), ctx);
        }
        if (e.isUnaryExpr()) {
            return taintSource(e.asUnaryExpr().getExpression(), ctx);
        }
        if (e.isConditionalExpr()) {
            ConditionalExpr c = e.asConditionalExpr();
            String s = taintSource(c.getThenExpr(), ctx);
            return s != null ? s : taintSource(c.getElseExpr(), ctx);
        }
        if (e.isMethodCallExpr()) {
            MethodCallExpr mc = e.asMethodCallExpr();
            String name = mc.getNameAsString();
            if (SERVLET_SOURCES.contains(name)) {
                return "HttpServletRequest." + name + "()";
            }
            if (isSanitizer(mc)) {
                return null; // результат санитайзера считается чистым
            }
            String ck = key(name, mc.getArguments().size());
            if (byKey.containsKey(ck) && !taintThrough.contains(ck)) {
                return null; // пользовательский метод не пропускает «грязь» через возврат
            }
            // taint-through или неизвестный (библиотечный) метод — консервативно: приёмник или аргумент
            String s = mc.getScope().isPresent() ? taintSource(mc.getScope().get(), ctx) : null;
            if (s != null) {
                return s;
            }
            for (Expression arg : mc.getArguments()) {
                s = taintSource(arg, ctx);
                if (s != null) {
                    return s;
                }
            }
            return null;
        }
        if (e.isObjectCreationExpr()) {
            for (Expression arg : e.asObjectCreationExpr().getArguments()) {
                String s = taintSource(arg, ctx);
                if (s != null) {
                    return s;
                }
            }
            return null;
        }
        if (e.isFieldAccessExpr()) {
            return taintSource(e.asFieldAccessExpr().getScope(), ctx);
        }
        if (e.isArrayAccessExpr()) {
            String s = taintSource(e.asArrayAccessExpr().getName(), ctx);
            return s != null ? s : taintSource(e.asArrayAccessExpr().getIndex(), ctx);
        }
        // прочее: обходим дочерние выражения
        for (Node child : e.getChildNodes()) {
            if (child instanceof Expression ce) {
                String s = taintSource(ce, ctx);
                if (s != null) {
                    return s;
                }
            }
        }
        return null;
    }

    private boolean isSanitizer(MethodCallExpr mc) {
        String n = mc.getNameAsString();
        return KNOWN_SANITIZERS.contains(n) || SANITIZER_NAME.matcher(n).matches();
    }

    private String webSource(Parameter p, boolean handler) {
        for (var ann : p.getAnnotations()) {
            if (WEB_BINDING.contains(ann.getNameAsString())) {
                return "параметр " + p.getNameAsString() + " (@" + ann.getNameAsString() + ")";
            }
        }
        // Необёрнутый простой параметр (или MultipartFile/HttpServletRequest) — источник
        // только у самого метода-обработчика, не у приватных хелперов
        // (их параметры «пачкаются» лишь межпроцедурно).
        String type = p.getType().asString();
        if (handler && (SIMPLE_TYPES.contains(type) || WEB_PARAM_TYPES.contains(type))) {
            if (WEB_PARAM_TYPES.contains(type)) {
                return "параметр " + p.getNameAsString() + " (" + type + " в контроллере)";
            }
            return "параметр " + p.getNameAsString() + " (ввод контроллера)";
        }
        return null;
    }

    /** Метод-обработчик запросов (@GetMapping/@PostMapping/@RequestMapping/…). */
    private boolean isHandler(CallableDeclaration<?> m) {
        for (String a : MAPPING) {
            if (m.isAnnotationPresent(a)) {
                return true;
            }
        }
        return false;
    }

    private static String key(String name, int argc) {
        return name + "/" + argc;
    }
}
