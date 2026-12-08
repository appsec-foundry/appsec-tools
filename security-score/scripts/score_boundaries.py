"""Bounded request-to-database flows from already selected source files.

Express: typed request parameters, SQL interpolation/concatenation and explicit
Sequelize/pg parameter binding, following one relative database export and one
unchanged local request-value alias. Java, Kotlin and Go: request values within
one method that reach SQL text or a command (see request_flows). No project
imports, calls, extra file reads, or claims about whole-program flows.
"""

from pathlib import PurePosixPath
import re

from score_languages import LITERAL


NAME = r"[A-Za-z_$][\w$]{0,127}"
SQL_MODULES = {"sequelize": {"Sequelize"}, "pg": {"Pool", "Client"}}
RULE = "DESIGN-DATA-BOUNDARY"


def pairs(code):
    result, stack = {}, []
    for index, char in enumerate(code):
        if char in "([{":
            stack.append((char, index))
        elif char in ")]}":
            if not stack or stack[-1][0] != {")": "(", "]": "[", "}": "{"}[char]:
                return None
            _, opening = stack.pop()
            result[opening] = index
    return None if stack else result


def unchanged(name, code):
    """Reject rebinding, shadow declarations and mutation of recognized bindings."""
    escaped = re.escape(name)
    return not re.search(
        rf"\b(?:let|var|function|class)\s+{escaped}\b|\b{escaped}\s*(?:=(?!=)|\+=|\+\+|--)",
        code,
    )


class Sources:
    def __init__(self, files, budget):
        self.files, self.budget, self.cache = files, budget, {}
        self.database_cache = {}

    def read(self, path):
        if path not in self.cache:
            self.budget.check()
            source = self.files.get(path, {})
            text = source.get("text", "")
            if source.get("fragment") or source.get("fragments"):
                self.cache[path] = None
            else:
                from score_core import javascript_code

                try:
                    code = javascript_code(text)
                    brackets = pairs(code)
                    self.cache[path] = (text, code, brackets) if brackets is not None else None
                except SyntaxError:
                    self.cache[path] = None
        return self.cache[path]

    def relative(self, path, module):
        if not module.startswith(".") or "\\" in module:
            return None
        parts = list(PurePosixPath(path).parent.parts)
        for part in module.split("/"):
            if part == "..":
                if not parts:
                    return None
                parts.pop()
            elif part not in {"", "."}:
                parts.append(part)
        root = "/".join(parts)
        candidates = [root] if PurePosixPath(root).suffix else [
            root + suffix for suffix in (".ts", ".js", ".mjs", ".cjs", "/index.ts", "/index.js")
        ]
        available = [candidate for candidate in candidates if candidate in self.files]
        return available[0] if len(available) == 1 else None

    def databases(self, path, *, exports=False):
        from score_architecture import js_imports

        if exports and path in self.database_cache:
            return self.database_cache[path]
        source = self.read(path)
        if source is None:
            return {}
        text, code, brackets = source
        constructors, result = set(), {}
        imports = list(js_imports(text, code))
        for binding, module, member in imports:
            if len(binding) <= 128 and module in SQL_MODULES and member in SQL_MODULES[module]:
                constructors.add(binding)
        factories, typed = set(), []
        scopes = functions(code, brackets)
        constructors = {
            name for name in constructors if unchanged(name, code)
            and not any(re.search(rf"(?:^|,)\s*{re.escape(name)}\s*(?:[:,)]|$)", code[a + 1:b]) for a, b, _, _ in scopes)
            and not re.search(rf"\bconst\s+{re.escape(name)}\b", code)
        }
        constructor_pattern = "|".join(re.escape(name) for name in sorted(constructors))
        for opening, closing, body, end in scopes:
            for parameter in code[opening + 1:closing].split(","):
                matched = re.fullmatch(rf"\s*({NAME})\s*:\s*({NAME})\s*", parameter)
                if matched and matched[2] in constructors and unchanged(matched[1], code[body + 1:end]):
                    typed.append((matched[1], body, end))
            declaration = re.search(rf"\bfunction\s+({NAME})\s*$", code[max(0, opening - 150):opening])
            if declaration and constructor_pattern:
                section = code[body + 1:end]
                if len(re.findall(r"\breturn\b", section)) == 1 and re.search(rf"\breturn\s+new\s+(?:{constructor_pattern})\s*\(", section):
                    factories.add(declaration[1])
        if constructor_pattern:
            initializer = rf"(?:new\s+(?:{constructor_pattern})|{'|'.join(re.escape(name) for name in sorted(factories)) or '(?!)'})\s*\("
            for match in re.finditer(rf"\b(export\s+)?(?:const|let)\s+({NAME})\s*=\s*({initializer})", code):
                self.budget.check()
                name = match[2]
                exported = bool(match[1]) or any(
                    re.search(rf"(?:^|,)\s*{re.escape(name)}\s*(?:,|$)", found[1])
                    for found in re.finditer(r"\bexport\s*\{([^{}]{1,1000})\}", code)
                )
                if exports and not exported:
                    continue
                assignments = list(re.finditer(rf"\b{re.escape(name)}\s*=(?!=)\s*", code))
                valid = True
                for assignment in assignments:
                    self.budget.check()
                    rhs = code[assignment.end():assignment.end() + 200]
                    supported = bool(re.match(initializer, rhs)) or any(
                        start < assignment.start() < end and re.match(rf"{re.escape(parameter)}\s*(?:[;}}]|\n|$)", rhs)
                        for parameter, start, end in typed
                    )
                    valid &= supported
                if valid and len(re.findall(rf"\b(?:const|let|var)\s+{re.escape(name)}\b", code)) == 1:
                    result[name] = {"file": path, "line": text.count("\n", 0, match.start()) + 1}
        if exports:
            self.database_cache[path] = result
            return result
        for binding, module, member in imports:
            self.budget.check()
            if len(binding) > 128:
                continue
            target = self.relative(path, module)
            if target is None or not unchanged(binding, code):
                continue
            if re.search(rf"\bconst\s+{re.escape(binding)}\b", code):
                continue
            for name, evidence in self.databases(target, exports=True).items():
                if member == "*":
                    result[binding + "." + name] = evidence
                elif member == name:
                    result[binding] = evidence
        return result


def request_types(text, code):
    names = set()
    for match in re.finditer(r"\bimport\s+(?:type\s+)?\{([^{}]{1,1000})\}\s+from\s*['\"]express['\"]", text):
        if code[match.start()].isspace():
            continue
        for member in match[1].split(","):
            parsed = re.fullmatch(rf"\s*(?:type\s+)?Request(?:\s+as\s+({NAME}))?\s*", member)
            if parsed:
                names.add(parsed[1] or "Request")
    return names


def functions(code, brackets):
    """Block-bodied functions only; nested scopes are kept separate."""
    result = []
    for opening, closing in brackets.items():
        if code[opening] != "(":
            continue
        after = re.match(r"\s*(=>)?\s*\{", code[closing + 1:closing + 100])
        if after is None:
            continue
        before = re.search(rf"({NAME})\s*$", code[max(0, opening - 100):opening])
        if not after[1] and before and before[1] in {"if", "while", "for", "switch", "catch", "with"}:
            continue
        body = closing + 1 + after.end() - 1
        end = brackets.get(body)
        if end is not None:
            result.append((opening, closing, body, end))
    return result


def direct_value(expression, request, aliases):
    value = rf"{re.escape(request)}\s*\.\s*(?:body|query|params)\s*(?:\.\s*{NAME}|\[\s*\])"
    # Literal defaults have been masked. Function calls and transformations are
    # intentionally excluded: they may implement an effective protection.
    if re.fullmatch(rf"\s*\(*\s*{value}\s*\)*\s*(?:(?:\|\||\?\?)\s*)?", expression):
        return True
    alias = re.fullmatch(rf"\s*\(*\s*({NAME})\s*\)*\s*", expression)
    return bool(alias and alias[1] in aliases)


def expression_functions(code, brackets):
    """Ranges of expression arrows and single-parameter callbacks, not sources."""
    ranges = []
    single = list(re.finditer(rf"\b{NAME}\s*=>\s*", code))
    enclosing, stack = {}, []
    for position in sorted(set(brackets) | {match.start() for match in single}):
        while stack and stack[-1] <= position:
            stack.pop()
        enclosing[position] = stack[-1] if stack else len(code)
        if position in brackets:
            stack.append(brackets[position])
    for opening, closing in brackets.items():
        if code[opening] != "(":
            continue
        arrow = re.match(r"\s*=>\s*", code[closing + 1:closing + 100])
        if arrow:
            start = closing + 1 + arrow.end()
            if start < len(code) and code[start] != "{":
                end = enclosing[opening]
                ranges.append((start, end))
    for match in single:
        start = match.end()
        end = brackets.get(start) if start < len(code) and code[start] == "{" else None
        if end is None:
            end = enclosing[match.start()]
        ranges.append((start, end))
    return ranges


def inspect(files, budget):
    from score_architecture import js_arguments
    from score_core import JS_EXTENSIONS

    sources, observations = Sources(files, budget), []
    for path in sorted(files):
        if PurePosixPath(path).suffix not in JS_EXTENSIONS:
            continue
        budget.check()
        source = sources.read(path)
        if source is None:
            continue
        text, code, brackets = source
        types = request_types(text, code)
        databases = sources.databases(path) if types else {}
        if not databases:
            continue
        scopes = functions(code, brackets)
        expressions = expression_functions(code, brackets)
        for opening, closing, body, end in scopes:
            budget.check()
            parameter = re.match(rf"\s*({NAME})\s*:\s*({NAME})\b", code[opening + 1:closing])
            if parameter is None or parameter[2] not in types:
                continue
            request = parameter[1]
            section = code[body + 1:end]
            if not unchanged(request, section) or re.search(rf"\bconst\s+{re.escape(request)}\b", section):
                continue
            aliases = set()
            for match in re.finditer(rf"\bconst\s+({NAME})(?:\s*:\s*{NAME})?\s*=([^;\n]{{1,1000}})", section):
                budget.check()
                if direct_value(match[2], request, ()) and unchanged(match[1], section[match.end():]):
                    aliases.add(match[1])
            for database, declaration in databases.items():
                # Do not infer a sink if an inner scope shadows its receiver.
                root = database.split(".")[0]
                if re.search(rf"(?:^|,)\s*{re.escape(root)}\b", code[opening + 1:closing]):
                    continue
                for call in re.finditer(rf"(?<![\w$.]){re.escape(database)}\s*\.\s*query\s*\(", section):
                    budget.check()
                    position = body + 1 + call.start()
                    if any(nbody > body and nbody < position < nend for _, _, nbody, nend in scopes):
                        continue
                    if any(body < start <= position < end for start, end in expressions):
                        continue
                    args = js_arguments(code, body + 1 + call.end() - 1, brackets)
                    if not args:
                        continue
                    start, stop = args[0]
                    active, raw = code[start:stop], text[start:stop]
                    local_aliases = {name for name in aliases if re.search(rf"\bconst\s+{re.escape(name)}\b", code[body + 1:start])}
                    request_pattern = rf"\b{re.escape(request)}\s*\.\s*(?:body|query|params)\b"
                    uses_request = bool(re.search(request_pattern, active)) or any(
                        re.search(rf"\b{re.escape(alias)}\b", active) for alias in local_aliases
                    )
                    if not re.search(r"\b(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b", raw, re.I) and not uses_request:
                        continue
                    direct = False
                    if raw.strip().startswith("`") and raw.strip().endswith("`"):
                        for interpolation in re.finditer(r"\$\{([^{}]{1,1000})\}", raw):
                            a, b = interpolation.span(1)
                            direct |= direct_value(active[a:b], request, local_aliases)
                    if "+" in active:
                        terms = active.split("+")
                        direct |= all(not term.strip() or direct_value(term, request, local_aliases) for term in terms) and any(direct_value(term, request, local_aliases) for term in terms)
                    status, reason = None, None
                    if direct:
                        status, reason = "violated", "HTTP request data is embedded in SQL text across the data-access boundary."
                        before = code[body + 1:position]
                        guards = [match for match in re.finditer(r"\bif\s*\(", before)]
                        guarded = any(
                            (finish := brackets.get(body + 1 + guard.end() - 1)) is not None
                            and (
                                re.search(request_pattern, code[body + 1 + guard.end():finish])
                                or any(re.search(rf"\b{re.escape(alias)}\b", code[body + 1 + guard.end():finish]) for alias in local_aliases)
                            )
                            for guard in guards
                        )
                        rewritten = re.search(request_pattern + rf"\s*\.\s*{NAME}\s*=(?!=)", before)
                        if guarded or rewritten:
                            status, reason = "unclear", "A preceding request validation or transformation needs review."
                    elif uses_request:
                        status, reason = "unclear", "A request-to-database transformation needs review."
                    elif not active.strip() and len(args) >= 2:
                        a, b = args[1]
                        binding = code[a:b].strip()
                        if (binding.startswith("[") or re.match(r"\{\s*(?:bind|replacements)\s*:", binding)) and re.search(request_pattern, binding):
                            status, reason = "satisfied", "HTTP request values are passed separately from literal SQL text."
                    if status:
                        observations.append({
                            "rule": RULE, "criterion": "query-binding", "status": status,
                            "file": path, "line": text.count("\n", 0, position) + 1,
                            "severity": "high", "area": "architecture", "certainty": "source-flow",
                            "reason": reason,
                            "source": {"file": path, "line": text.count("\n", 0, opening) + 1, "offset": opening},
                            "database_declaration": declaration,
                        })
    return observations


# --- Java, Kotlin and Go ------------------------------------------------------
#
# Same-method flows only: a Spring request parameter, a servlet request accessor
# or a Go net/http, gin, echo or fiber request accessor that reaches SQL text or
# a command, directly or through one unchanged local variable. Numeric and other
# non-text parameters cannot carry SQL or command text and are not sources.

SPRING_SOURCES = {"RequestParam", "PathVariable", "RequestHeader", "CookieValue"}
NEUTRAL_ANNOTATIONS = SPRING_SOURCES | {"NotNull", "NotBlank", "NotEmpty", "Nullable", "NonNull", "Valid"}
TEXT_TYPES = {"String", "String?", "CharSequence", "CharSequence?", "java.lang.String"}
JVM_SOURCE_TOKEN = re.compile(r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue)\b|\bServletRequest\b|\bHttpServletRequest\b")
JVM_HEAD = re.compile(r"\s*(?:throws\s+[\w.,\s]{1,300}?|:\s*[\w.<>?,\s]{1,300}?)?\s*\{")
GO_FUNC = re.compile(r"\bfunc\s*(?:\([^()]{0,300}\)\s*)?(?:[A-Za-z_]\w*\s*)?(?:\[[^\[\]]{0,300}\]\s*)?\(")
GO_REQUEST = {
    "http": (r"\*\s*http\s*\.\s*Request", r"{r}\s*\.\s*(?:URL\s*\.\s*Query\s*\(\s*\)\s*\.\s*Get|FormValue|PostFormValue|PathValue|Header\s*\.\s*Get)\s*\([^()]*\)"
             r"|chi\s*\.\s*URLParam\s*\(\s*{r}\s*,[^()]*\)|mux\s*\.\s*Vars\s*\(\s*{r}\s*\)\s*\[[^\[\]]*\]"),
    "gin": (r"\*\s*gin\s*\.\s*Context", r"{r}\s*\.\s*(?:Query|DefaultQuery|Param|PostForm|DefaultPostForm|GetHeader)\s*\([^()]*\)"),
    "echo": (r"echo\s*\.\s*Context", r"{r}\s*\.\s*(?:QueryParam|Param|FormValue)\s*\([^()]*\)"),
    "fiber": (r"\*\s*fiber\s*\.\s*Ctx", r"{r}\s*\.\s*(?:Query|Params|FormValue)\s*\([^()]*\)"),
}
SERVLET_ACCESSOR = r"{r}\s*\.\s*(?:getParameter|getHeader|getQueryString|getPathInfo)\s*\([^()]*\)"
FORMAT_CALL = re.compile(r"(?:String\s*\.\s*format|fmt\s*\.\s*Sprintf|MessageFormat\s*\.\s*format)\s*\(")
FORMATTED = re.compile(r"(\"[^\"\n]*\"|\"\"\"[^\"]*\"\"\")\s*\.\s*(?:formatted|format)\s*\(")
# Checks that only reject empty or missing values do not restrict content.
PRESENCE_CHECK = (
    r"{n}\s*(?:==|!=)\s*(?:\"\"|null|nil)|(?:\"\"|null|nil)\s*(?:==|!=)\s*{n}"
    r"|{n}\s*\??\.\s*(?:isEmpty|isBlank|isNullOrEmpty|isNullOrBlank)\s*\(\s*\)"
    r"|(?:StringUtils|Strings|ObjectUtils)\s*\.\s*(?:isEmpty|isBlank|hasText|hasLength|isNotEmpty|isNotBlank|isNullOrEmpty)\s*\(\s*{n}\s*\)"
    r"|len\s*\(\s*{n}\s*\)\s*(?:==|!=|>|<|>=|<=)\s*0"
)
PRESENCE = re.compile(PRESENCE_CHECK.format(n=r"[A-Za-z_]\w*"))
IDENTIFIER = re.compile(r"(?<![\w.$])[A-Za-z_]\w*")
# Reassignment, compound assignment or builder append of a name.
CHANGE = re.compile(r"(?<![\w.$])([A-Za-z_]\w*)\s*(?:=(?!=)|\+=|:=|\+\+|--|\.\s*(?:append|WriteString|Write)\s*\()")
BINDING_CALL = re.compile(r"\.\s*set(?:String|NString|Object|Parameter|Long|Int|Integer)?\s*\(")
MAX_DEPTH = 8  # nested operands beyond this stay unresolved
JVM_PREPARED = {"prepareStatement", "prepareCall", "createQuery", "createNativeQuery", "createSQLQuery"}


def innermost(spans, positions):
    """Index of the innermost span containing each position; spans nest or are disjoint."""
    events = sorted([(start, 0, index) for index, (start, _) in enumerate(spans)]
                    + [(position, 1, index) for index, position in enumerate(positions)])
    stack, result = [], [None] * len(positions)
    for position, kind, index in events:
        while stack and spans[stack[-1]][1] < position:
            stack.pop()
        if kind == 0:
            stack.append(index)
        else:
            result[index] = stack[-1] if stack else None
    return result


def strip_parens(source, start, end):
    """Trimmed span without redundant enclosing parentheses."""
    code = source.code
    while True:
        while start < end and code[start].isspace():
            start += 1
        while end > start and code[end - 1].isspace():
            end -= 1
        if not (start < end and code[start] == "(" and source.closing(start) == end - 1):
            return start, end
        start, end = start + 1, end - 1


class Method:
    """One declaration with request sources: names, accessor and its body span."""

    def __init__(self, source, head, body, names, accessor, mentions):
        self.source, self.head, self.body = source, head, body
        self.names, self.accessor, self.mentions = set(names), accessor, set(mentions)
        self.locals, self.guards, self.bindings = {}, {}, []
        start, end = body
        section = source.code[start + 1:end]
        if not source.afford(len(section)):
            return
        # One index per body: a search per name made crafted bodies quadratic.
        changes = {}
        for match in CHANGE.finditer(source.code, start + 1, end):
            changes[match[1]] = match.start(1)  # the last change of each name
        for name in list(self.names):
            if name in changes:
                self.names.discard(name)
                self.mentions.add(name)  # a changed value needs review, not silence
        declarations = {}
        for match in re.finditer(
            r"(?:\b(?:final\s+)?(?:String|CharSequence|var|val)\s+|(?:^|[;{}\n])[ \t]*(?:var[ \t]+)?)"
            r"([A-Za-z_]\w*)(?:\s*:\s*String\??|[ \t]+string)?\s*(:=|=(?!=))",
            section,
        ):
            declarations.setdefault(match[1], []).append((start + 1 + match.start(1), start + 1 + match.end()))
        for depth in (0, 1):  # request aliases first, then text built from them
            for name, offsets in declarations.items():
                if len(offsets) != 1 or name in self.names or name in self.locals:
                    continue
                at, value_start = offsets[0]
                if changes.get(name, at) > at:
                    continue
                value_end = source.statement_end(value_start)
                if not source.afford(value_end - value_start):
                    return
                kind = self.kind(value_start, value_end)
                if kind == "value" or (depth and kind in {"literal", "constructed"}):
                    self.locals[name] = (kind, value_start, value_end)
                if self.uses(value_start, value_end):
                    self.mentions.add(name)
        for match in re.finditer(r"\bif\b\s*(\()?", section):
            opening = start + 1 + match.end() - 1
            if match[1]:
                closing = source.closing(opening)
            else:
                brace = source.code.find("{", opening, end)
                closing = None if brace < 0 else brace
            if closing is None or not source.afford(closing - opening):
                continue
            condition = PRESENCE.sub(" ", source.code[opening:closing + 1])
            for name in IDENTIFIER.findall(condition):
                self.guards.setdefault(name, start + 1 + match.start())  # first guard per name
        for match in BINDING_CALL.finditer(section):
            spans = source.arguments(start + 1 + match.end() - 1)
            if spans and len(spans) >= 2 and self.kind(*spans[-1]) == "value":
                self.bindings.append(start + 1 + match.start())

    def value(self, piece):
        return piece in self.names or (piece in self.locals and self.locals[piece][0] == "value") or bool(
            self.accessor and self.accessor.fullmatch(piece)
        )

    def used(self, start, end):
        """Request-derived names in code[start:end]."""
        return {name for name in IDENTIFIER.findall(self.source.code, start, end)
                if name in self.mentions or name in self.names}

    def uses(self, start, end):
        piece = self.source.code[start:end]
        return bool(self.accessor and self.accessor.search(piece)) or bool(self.used(start, end)) or self.templates_use(start, end)

    def templates_use(self, start, end):
        names = self.mentions | self.names
        for match in re.finditer(r"\$\{([^{}]*)\}|\$([A-Za-z_]\w*)", self.source.text[start:end]):
            if self.source.is_code(start + match.start()) and (match[2] or match[1].strip()) in names:
                return True
        return False

    def kind(self, start, end, depth=0):
        """value, constructed (literal text with request values), literal or other."""
        source = self.source
        start, end = strip_parens(source, start, end)
        piece = source.code[start:end]
        if not piece or depth > MAX_DEPTH:
            return "other"
        if self.value(piece):
            return "value"
        if LITERAL.fullmatch(piece):
            parts = list(re.finditer(r"\$\{([^{}]*)\}|\$([A-Za-z_]\w*)", source.text[start:end]))
            parts = [m for m in parts if source.is_code(start + m.start())]
            if not parts:
                return "literal"
            return "constructed" if all(self.value((m[2] or m[1]).strip()) for m in parts) else "other"
        operands = source.parts(start, end)
        if operands:
            kinds = [self.kind(*span, depth=depth + 1) for span in operands]
            if all(kind in {"literal", "value", "constructed"} for kind in kinds):
                return "constructed" if set(kinds) - {"literal"} else "literal"
            return "other"
        call = FORMAT_CALL.match(piece) or FORMATTED.match(piece)
        if call and source.closing(start + call.end() - 1) == end - 1:
            spans = source.arguments(start + call.end() - 1) or []
            if FORMAT_CALL.match(piece):
                if not spans or self.kind(*spans[0], depth=depth + 1) != "literal":
                    return "other"
                spans = spans[1:]
            kinds = [self.kind(*span, depth=depth + 1) for span in spans]
            if kinds and all(kind in {"literal", "value"} for kind in kinds):
                return "constructed" if "value" in kinds else "literal"
            return "other"
        if piece in self.locals:
            return self.locals[piece][0]
        return "other"

    def guarded(self, position, names):
        """A preceding condition, other than a presence check, reads one of names."""
        return any(self.guards.get(name, position) < position for name in names)


def jvm_methods(source):
    code, heads = source.code, []
    tokens = [match.start() for match in JVM_SOURCE_TOKEN.finditer(code)]
    if not tokens:
        return []
    source.closing(0)
    parens = [(opening, closing) for opening, closing in source.closings.items() if code[opening] == "("]
    seen = set()
    for index in innermost(parens, tokens):
        if index is None or index in seen:
            continue
        seen.add(index)
        opening, closing = parens[index]
        before = re.search(r"([A-Za-z_]\w*)\s*$", code[max(0, opening - 128):opening])
        if not before or before[1] in {"if", "for", "while", "switch", "catch", "synchronized", "when", "return", "new"}:
            continue
        head = JVM_HEAD.match(code, closing + 1)
        if not head:
            continue
        brace = head.end() - 1
        end = source.closing(brace)
        if end is None:
            continue
        names, mentions, accessors = set(), set(), []
        for start, stop in source.arguments(opening) or []:
            parameter = code[start:stop]
            annotations = set(re.findall(r"@([\w.]+)", parameter))
            bare = re.sub(r"@[\w.]+(?:\s*\([^()]*\))?", " ", parameter).strip()
            java = re.fullmatch(r"(?:final\s+)?([\w.]+(?:\s*<[^<>]*>)?\??)\s+([A-Za-z_]\w*)", bare)
            kotlin = re.fullmatch(r"(?:va[lr]\s+)?([A-Za-z_]\w*)\s*:\s*([\w.]+(?:\s*<[^<>]*>)?\??)(?:\s*=.*)?", bare, re.S)
            kind, name = (java[1], java[2]) if java else (kotlin[2], kotlin[1]) if kotlin else (None, None)
            if name is None:
                continue
            if kind.rstrip("?").endswith("ServletRequest"):
                accessors.append(SERVLET_ACCESSOR.format(r=re.escape(name)))
            elif annotations & SPRING_SOURCES and kind in TEXT_TYPES:
                (names if annotations <= NEUTRAL_ANNOTATIONS else mentions).add(name)
        if names or mentions or accessors:
            accessor = re.compile("|".join(f"(?:{a})" for a in accessors)) if accessors else None
            heads.append(Method(source, opening, (brace, end), names, accessor, mentions))
    return heads


def go_methods(source):
    code, heads = source.code, []
    for match in GO_FUNC.finditer(code):
        opening = match.end() - 1
        closing = source.closing(opening)
        if closing is None:
            continue
        brace = re.compile(r"[^{};\n]{0,300}?\{").match(code, closing + 1)
        if not brace:
            continue
        end = source.closing(brace.end() - 1)
        if end is None:
            continue
        accessors = []
        for start, stop in source.arguments(opening) or []:
            parameter = code[start:stop]
            for pattern, accessor in GO_REQUEST.values():
                found = re.fullmatch(rf"([A-Za-z_]\w*)\s+{pattern}", parameter)
                if found:
                    accessors.append(accessor.format(r=re.escape(found[1])))
        if accessors:
            accessor = re.compile("|".join(f"(?:{a})" for a in accessors))
            heads.append(Method(source, opening, (brace.end() - 1, end), (), accessor, ()))
    return heads


def sql_sinks(source, go):
    """(position, SQL argument index, method name, spans) like the score_languages detectors."""
    from score_languages import GO_DB_RECEIVER, GO_SQL_INDEX, JDBC_RECEIVER, SQL_GENERIC, SQL_SPECIFIC

    code = source.code
    if go:
        for match in re.finditer(r"(?:(\w+)\s*)?\.\s*(" + "|".join(GO_SQL_INDEX) + r")\s*\(", code):
            receiver, method = match[1] or "", match[2]
            if re.search(r"(?i)stmt|statement", receiver) or (receiver and not GO_DB_RECEIVER.search(receiver)):
                continue
            if not receiver and method in {"Select", "Get", "SelectContext", "GetContext"}:
                continue
            yield match.start(), GO_SQL_INDEX[method], method, match.end() - 1
        return
    names = "|".join(sorted(SQL_SPECIFIC | SQL_GENERIC))
    for match in re.finditer(r"(?:(\w+)\s*\??\.\s*)?\b(" + names + r")\s*\(", code):
        if match[2] in SQL_GENERIC and not (match[1] and JDBC_RECEIVER.search(match[1])):
            continue
        yield match.start(), 0, match[2], match.end() - 1


def command_sinks(source, go):
    from score_languages import alias_pattern, go_alias, go_imports, vector_elements

    if go:
        aliases = go_alias(go_imports(source), "os/exec")
        if not aliases:
            return
        for match in re.finditer(alias_pattern(aliases) + r"Command(Context)?\s*\(", source.code):
            spans = source.arguments(match.end() - 1)
            if spans:
                yield match.start(), spans[1:] if match[1] else spans
        return
    for match in re.finditer(r"\bgetRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|(?<![\w.])(?:new\s+)?ProcessBuilder\s*\(", source.code):
        spans = source.arguments(match.end() - 1)
        if spans:
            yield match.start(), vector_elements(source, spans)


def request_flows(files, budget):
    """DESIGN-DATA-BOUNDARY rows for Java, Kotlin and Go, plus (file, line) of
    command calls that receive request text. A file whose work allowance runs
    out contributes nothing; its generic observations remain review hints."""
    from score_core import GO_EXTENSIONS, JVM_EXTENSIONS
    from score_languages import Source, brace_code

    rows, commands = [], set()
    for path in sorted(files):
        suffix = PurePosixPath(path).suffix.lower()
        if suffix not in JVM_EXTENSIONS | GO_EXTENSIONS:
            continue
        budget.check()
        source_file = files[path]
        if source_file.get("fragment") or source_file.get("fragments"):
            continue
        text = source_file.get("text", "")
        try:
            source = Source(text, brace_code(text, suffix))
        except SyntaxError:
            continue
        go = suffix in GO_EXTENSIONS
        methods = go_methods(source) if go else jvm_methods(source)
        if not methods:
            continue
        found, flows = [], set()
        bodies = [method.body for method in methods]
        sinks = list(sql_sinks(source, go))
        for (position, index, name, opening), owner in zip(sinks, innermost(bodies, [s[0] for s in sinks])):
            budget.check()
            if owner is None:
                continue
            method = methods[owner]
            spans = source.arguments(opening)
            if not spans or len(spans) <= index:
                continue
            kind = method.kind(*spans[index])
            used = method.used(*spans[index]) | set(IDENTIFIER.findall(source.code, *spans[index])) & set(method.locals)
            local = source.code[slice(*strip_parens(source, *spans[index]))]
            if local in method.locals:
                _, value_start, value_end = method.locals[local]
                if not source.afford(value_end - value_start):
                    break
                used |= method.used(value_start, value_end)
            status = reason = None
            if kind in {"value", "constructed"}:
                if method.guarded(position, used):
                    status, reason = "unclear", "A preceding request validation or transformation needs review."
                else:
                    status, reason = "violated", "HTTP request data is embedded in SQL text across the data-access boundary."
            elif kind == "literal":
                bound = any(method.kind(*span) == "value" or method.uses(*span) for span in spans[index + 1:])
                if bound or (name in JVM_PREPARED and any(position < at < method.body[1] for at in method.bindings)):
                    status, reason = "satisfied", "HTTP request values are passed separately from literal SQL text."
            elif method.uses(*spans[index]) or local in method.mentions:
                status, reason = "unclear", "A request-to-database transformation needs review."
            if status:
                line = source.line(position)
                found.append({
                    "rule": RULE, "criterion": "query-binding", "status": status, "file": path, "line": line,
                    "severity": "high", "area": "architecture", "certainty": "source-flow", "reason": reason,
                    "source": {"file": path, "line": source.line(method.head), "offset": method.head},
                })
        sinks = list(command_sinks(source, go))
        for (position, elements), owner in zip(sinks, innermost(bodies, [s[0] for s in sinks])):
            budget.check()
            if owner is None:
                continue
            method = methods[owner]
            names = set()
            for span in elements:
                names |= set(IDENTIFIER.findall(source.code, *span))
            if any(method.kind(*span) in {"value", "constructed"} for span in elements) and not method.guarded(position, names):
                flows.add((path, source.line(position)))
        if source.exhausted:
            continue  # fail to review hints, never to partial evidence
        rows += found
        commands |= flows
    return rows, commands
