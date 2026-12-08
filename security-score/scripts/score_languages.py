"""Java, Kotlin and Go detectors, including Spring Boot configuration.

Narrow lexical patterns over masked source: comments and literal contents are
blanked with offsets kept, so a code pattern never matches inside a string or a
comment. Values are read from the original text only at code positions. Nothing
is compiled, resolved across files or executed.
"""

from bisect import bisect_right
from pathlib import PurePosixPath
import re

from score_core import (
    DIGEST_WORDS,
    GO_EXTENSIONS,
    JVM_EXTENSIONS,
    SECRET_PAIRS,
    SECRET_WORDS,
    identifier_named,
)


# --- Lexer -----------------------------------------------------------------


def brace_code(text, suffix):
    """Mask comments and literal contents of Java, Kotlin or Go source.

    Offsets and line breaks are kept and quote delimiters stay, so a literal reads
    as an empty string. Kotlin template markers keep their $ and the expression
    inside ${...} stays code. An unterminated literal or comment raises
    SyntaxError, which leaves dependent checks unresolved.
    """
    kotlin, go = suffix == ".kt", suffix == ".go"
    out = list(text)
    size = len(text)
    templates = []  # Kotlin: [quote, brace depth] per open template expression

    def blank(start, end):
        for index in range(start, end):
            if out[index] != "\n":
                out[index] = " "

    def string_body(index, quote):
        raw = quote == "`" or (kotlin and quote == '"""')
        while index < size:
            char = text[index]
            if quote == '"""' and text.startswith('"""', index):
                while text.startswith('""""', index):  # extra quotes belong to the content
                    out[index] = " "
                    index += 1
                return index + 3
            if char == quote and len(quote) == 1:
                return index + 1
            if char == "\\" and not raw:
                blank(index, min(index + 2, size))
                index += 2
                continue
            if kotlin and char == "$" and quote != "'":
                if text.startswith("${", index):
                    out[index + 1] = " "
                    templates.append([quote, 0])
                    return index + 2
                if index + 1 < size and (text[index + 1].isalpha() or text[index + 1] == "_"):
                    index += 1
                    while index < size and (text[index].isalnum() or text[index] == "_"):
                        out[index] = " "
                        index += 1
                    continue
            if char == "\n" and quote in {'"', "'"}:
                raise SyntaxError("Unterminated literal")
            if char != "\n":
                out[index] = " "
            index += 1
        raise SyntaxError("Unterminated literal")

    index = 0
    while index < size:
        char = text[index]
        if templates and char == "{":
            templates[-1][1] += 1
        elif templates and char == "}":
            if templates[-1][1] == 0:
                quote = templates.pop()[0]
                out[index] = " "
                index = string_body(index + 1, quote)
                continue
            templates[-1][1] -= 1
        elif text.startswith("//", index):
            end = text.find("\n", index)
            end = size if end < 0 else end
            blank(index, end)
            index = end
            continue
        elif text.startswith("/*", index):
            depth, cursor = 1, index + 2
            while cursor < size and depth:
                if kotlin and text.startswith("/*", cursor):
                    depth, cursor = depth + 1, cursor + 2
                elif text.startswith("*/", cursor):
                    depth, cursor = depth - 1, cursor + 2
                else:
                    cursor += 1
            if depth:
                raise SyntaxError("Unterminated comment")
            blank(index, cursor)
            index = cursor
            continue
        elif char in {'"', "'"} or (go and char == "`"):
            quote = '"""' if not go and text.startswith('"""', index) else char
            index = string_body(index + len(quote), quote)
            continue
        index += 1
    if templates:
        raise SyntaxError("Unterminated template")
    return "".join(out)


# --- Shared helpers ----------------------------------------------------------

# A masked literal: delimiters with blanks, newlines and Kotlin template markers.
LITERAL = re.compile(r'"""[^"]*"""|"[^"\n]*"|`[^`]*`')
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "/bin/sh", "/bin/bash", "/usr/bin/bash",
          "/bin/zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
SHELL_FLAGS = {"-c", "/c", "/C", "-Command", "-command"}
IMPORT_LINE = re.compile(r"\s*import\b")
NON_SPACE = re.compile(r"\S")


# Start of a Go/Kotlin function or a Java/Kotlin method with a modifier; methods
# without one fall back to an earlier boundary, which only widens the scope.
# Possessive quantifiers keep crafted modifier runs linear.
FUNCTION_HEADER = re.compile(
    r"(?m)^[ \t]*+(?:func\b|fun\b|(?:(?:public|private|protected|internal|static|final"
    r"|override|suspend|open|abstract|synchronized)[ \t]++)++"
    r"[\w<>\[\],.?]++(?:[ \t]++[\w<>\[\],.?]++)*+[ \t]*+\()"
)
ASSIGNMENT = re.compile(  # overlapping, like one search per name
    r"(?=(?<![\w.])([A-Za-z_]\w*)\s*(?::\s*[\w<>?,. \[\]]+?)?\s*(\+?=|:=)(?!=))"
)
APPEND = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\.\s*(?:append|WriteString|Write)\s*\(")
# Inspected characters allowed per file. Ordinary code stays far below it; crafted
# nesting or repetition would otherwise make one untrusted file take minutes.
WORK_PER_CHARACTER, WORK_MINIMUM = 4, 64 * 1024


class Source:
    """One file's original text, masked code and line index."""

    def __init__(self, text, code):
        self.text, self.code = text, code
        self.breaks = [match.start() for match in re.finditer("\n", code)]
        self.closings = None
        self.criteria = None
        self.assigned = self.appended = self.headers = None
        self.resolved = {}
        self.work = WORK_PER_CHARACTER * len(code) + WORK_MINIMUM
        self.exhausted = False

    def afford(self, size):
        """Charge size inspected characters; False once the file's allowance is spent,
        which leaves the rule unclear for this file instead of slow."""
        self.work -= size
        self.exhausted = self.exhausted or self.work < 0
        return not self.exhausted

    def line(self, index):
        return bisect_right(self.breaks, index) + 1

    def is_code(self, index):
        """True where the original text is code, not comment or literal content."""
        return index < len(self.code) and not self.code[index].isspace()

    def import_line(self, index):
        return bool(IMPORT_LINE.match(self.code, self.code.rfind("\n", 0, index) + 1))

    def find(self, pattern, flags=0):
        """Matches in the original text that start at a code position."""
        return [m for m in re.finditer(pattern, self.text, flags) if self.is_code(m.start())]

    def closing(self, opening):
        """Index of the bracket closing the one at opening, or None if unbalanced."""
        if self.closings is None:
            # One pass for the whole file: a scan per call made crafted files quadratic.
            # A mismatched closer leaves every bracket still open unbalanced.
            pairs = {"(": ")", "[": "]", "{": "}"}
            self.closings, stack = {}, []
            for index, char in enumerate(self.code):
                if char in pairs:
                    stack.append((index, pairs[char]))
                elif char in ")]}" and stack:
                    if stack[-1][1] == char:
                        self.closings[stack.pop()[0]] = index
                    else:
                        stack.clear()
        return self.closings.get(opening)

    def arguments(self, opening):
        """Trimmed (start, end) spans of top-level arguments, or None if unbalanced."""
        end = self.closing(opening)
        # Callers inspect at most the call's span, so charging it bounds their work.
        if end is None or not self.afford(end - opening):
            return None
        code, spans, start, index = self.code, [], opening + 1, opening + 1
        while index < end:
            char = code[index]
            if char in "([{":
                # Brackets inside a balanced call are balanced; skip nested calls.
                index = self.closings[index] + 1
                continue
            if char == ",":
                spans.append((start, index))
                start = index + 1
            index += 1
        if NON_SPACE.search(code, start, end) or spans:
            spans.append((start, end))
        trimmed = []
        for start, end in spans:
            first = NON_SPACE.search(code, start, end)
            if first is None:
                trimmed.append((end, start))  # as strip() of an all-space piece gives
                continue
            last = end
            while code[last - 1].isspace():
                last -= 1
            trimmed.append((first.start(), last))
        return trimmed

    def literal_value(self, span):
        """The value of a single plain literal argument, else None."""
        piece = self.text[span[0]:span[1]]
        match = re.fullmatch(r'"((?:[^"\\\n]|\\.)*)"|`([^`]*)`', piece)
        if not match or "$" in self.code[span[0]:span[1]]:
            return None
        return match[1] if match[1] is not None else match[2]

    def skip_literal(self, index):
        """Index after the masked literal starting at index."""
        quote = '"""' if self.code.startswith('"""', index) else self.code[index]
        close = self.code.find(quote, index + len(quote))
        return len(self.code) if close < 0 else close + len(quote)

    def statement_end(self, start):
        """End of an expression: ; or , or a closing bracket at depth zero, or a line
        break that does not continue the expression."""
        # Positions instead of slices per line break: slices made crafted files quadratic.
        depth, index, code = 0, start, self.code
        last, ahead = None, start  # last code character so far; next one after a break
        while index < len(code):
            char = code[index]
            if char in '"`':
                last = char
                index = self.skip_literal(index)
                continue
            if char in "([{":
                depth += 1
            elif char in ")]}":
                if depth == 0:
                    return index
                depth -= 1
            elif depth == 0 and char in ";,":
                return index
            elif depth == 0 and char == "\n":
                if ahead <= index:
                    ahead = NON_SPACE.search(code, index)
                    ahead = ahead.start() if ahead else len(code)
                if last and not (last in "+=(." or code.startswith(("+", "."), ahead)):
                    return index
            if not char.isspace():
                last = char
            index += 1
        return index

    def parts(self, start, end):
        """Operand spans of a top-level + chain; empty without one."""
        parts, depth, begin, index = [], 0, start, start
        while index < end:
            char = self.code[index]
            if char in '"`':
                index = self.skip_literal(index)
                continue
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif char == "+" and depth == 0:
                parts.append((begin, index))
                begin = index + 1
            index += 1
        parts.append((begin, end))
        return parts if len(parts) > 1 else []

    def expression(self, start, end, depth=0):
        """literal, constructed or unknown for the masked expression code[start:end]."""
        piece = self.code[start:end].strip()
        if not piece:
            return "unknown"
        literals = list(LITERAL.finditer(piece))
        outside = LITERAL.sub('""', piece)
        templated = any("$" in match[0] for match in literals)
        if literals and not templated and re.fullmatch(r'""(?:\s*\+\s*"")*', outside):
            return "literal"
        if re.match(r"(?:String\s*\.\s*format|fmt\s*\.\s*Sprint(?:f|ln)?|MessageFormat\s*\.\s*format)\s*\(", piece) or re.search(
            r'""\s*\.\s*(?:formatted|format)\s*\(', outside
        ):
            return "constructed" if literals else "unknown"
        if literals and (templated or "+" in outside):
            return "constructed"
        if depth < 2:
            name = re.fullmatch(r"([A-Za-z_]\w*)(?:\s*\.\s*(?:toString|String)\s*\(\s*\))?", piece)
            if name:
                return self.resolve(name[1], depth + 1, before=start)
            kinds = {self.expression(*span, depth=depth + 1) for span in self.parts(start, end)}
            if "constructed" in kinds:
                return "constructed"
        return "unknown"

    def resolve(self, name, depth=1, before=None):
        """Classify every assignment or builder append to a name in this file.

        With `before`, only those in the function around that position count, so
        a reused local name such as `query` built in one function does not taint
        a literal one in another.
        """
        if self.headers is None:
            self.headers = [m.start() for m in FUNCTION_HEADER.finditer(self.code)]
        start_at, end_at = 0, len(self.code)
        if before is not None:
            index = bisect_right(self.headers, before)
            start_at = self.headers[index - 1] if index else 0
            end_at = self.headers[index] if index < len(self.headers) else end_at
        key = (name, depth, start_at)
        if key in self.resolved:
            return self.resolved[key]
        if self.assigned is None:
            # One index per file; a search per name made crafted files quadratic.
            self.assigned, self.appended = {}, {}
            for match in ASSIGNMENT.finditer(self.code):
                self.assigned.setdefault(match[1], []).append(match.end(2))
            for match in APPEND.finditer(self.code):
                self.appended.setdefault(match[1], []).append(match.end() - 1)
        kinds = set()
        def scoped(position):
            return start_at <= position < end_at

        for start in filter(scoped, self.assigned.get(name, [])):
            if self.exhausted:
                break
            end = self.statement_end(start)
            if self.afford(end - start):
                kinds.add(self.expression(start, end, depth))
        for opening in filter(scoped, self.appended.get(name, [])):
            for span in (self.arguments(opening) or [])[:1]:
                # Appending anything but a literal mixes data into the built text.
                kinds.add("literal" if self.expression(*span, depth=depth) == "literal" else "constructed")
        if self.exhausted:
            kinds.add("unknown")
        if "constructed" in kinds:
            kind = "constructed"
        elif kinds == {"literal"}:
            kind = "literal"
        else:
            kind = "unknown"
        self.resolved[key] = kind
        return kind


SQL_STATUS = {"literal": "satisfied", "constructed": "violated", "unknown": "unclear"}


def command_status(source, elements):
    """A shell with -c and a non-literal command violates; argument vectors without
    a shell keep data out of command parsing."""
    if not elements:
        return None
    values = [source.literal_value(span) for span in elements]
    if any(source.code[span[0]:span[1]].endswith("...") for span in elements):
        values.append(None)
    program = values[0]
    if program is None:
        return "unclear"
    if program in SHELLS and len(values) > 1 and values[1] in SHELL_FLAGS:
        return "satisfied" if all(value is not None for value in values[2:]) else "violated"
    return "satisfied"


def vector_elements(source, spans):
    """Unwrap List.of/listOf/arrayOf/new String[]{...} given as the only argument."""
    if len(spans) != 1:
        return spans
    start, end = spans[0]
    match = re.match(
        r"(?:List\s*\.\s*of|Arrays\s*\.\s*asList|listOf|mutableListOf|arrayOf)\s*\(|new\s+String\s*\[\s*\]\s*\{",
        source.code[start:end],
    )
    if not match:
        return spans
    return source.arguments(start + match.end() - 1) or spans


def unique(rows):
    return sorted(set(rows))


# --- Java and Kotlin -----------------------------------------------------------

SQL_SPECIFIC = {
    "createQuery", "createNativeQuery", "createSQLQuery", "executeQuery", "executeUpdate",
    "executeLargeUpdate", "prepareStatement", "prepareCall", "addBatch", "queryForObject",
    "queryForList", "queryForMap", "queryForRowSet", "queryForStream", "queryForLong", "queryForInt",
}
SQL_GENERIC = {"query", "update", "execute", "batchUpdate", "sql"}
JDBC_RECEIVER = re.compile(r"(?i)jdbc|template|statement|stmt|conn")
SPRING_REPOSITORY = re.compile(
    r"\binterface\s+\w+[^{;]*?\b(?:Jpa|Crud|PagingAndSorting|ListCrud|ListPagingAndSorting|R2dbc|ReactiveCrud|"
    r"CoroutineCrud|Mongo|Elasticsearch|Reactive)?Repository\s*<"
)


def criteria_object(source, piece):
    """A JPA Criteria query object, declared by type or built by createQuery(X.class)."""
    if not re.fullmatch(r"[A-Za-z_]\w*", piece):
        return False
    if source.criteria is None:
        # Collected once per file; searching the file per call made crafted files quadratic.
        code, names, covered = source.code, set(), 0
        for match in re.finditer(r"\bCriteria(?:Query|Update|Delete)\s*<", code):
            if match.start() < covered:
                continue  # inside an earlier declaration, which ends at the same ; or =
            end = re.compile(r"[;=]").search(code, match.end())
            covered = len(code) if end is None else end.start()
            names.update(m[1] for m in re.finditer(r">\s+(\w+)", code[match.end():covered]))
        names.update(m[1] for m in re.finditer(
            r"(?<![\w.])([A-Za-z_]\w*)\s*(?::\s*[\w<>?, ]+)?\s*=\s*\w+\s*\.\s*create(?:Query|CriteriaUpdate|CriteriaDelete)"
            r"\s*\(\s*\w+\s*(?:\.\s*class|::\s*class)",
            code,
        ))
        source.criteria = names
    return piece in source.criteria


def jvm_sql(source):
    rows = []
    names = "|".join(sorted(SQL_SPECIFIC | SQL_GENERIC))
    for match in re.finditer(r"(?:(\w+)\s*\??\.\s*)?\b(" + names + r")\s*\(", source.code):
        receiver, method = match[1], match[2]
        if method in SQL_GENERIC and not (receiver and JDBC_RECEIVER.search(receiver)):
            continue
        spans = source.arguments(match.end() - 1)
        if not spans:
            continue
        first = source.code[spans[0][0]:spans[0][1]]
        if (
            "->" in first or first.startswith("{")
            or re.search(r"(?:\.\s*class|::\s*class(?:\s*\.\s*java)?)$", first)
            or re.match(r"(?:any\w*|eq|argThat|isA|notNull|isNull)\s*\(", first)
            or criteria_object(source, first)
        ):
            continue  # callbacks, Criteria API objects and test matchers carry no SQL text
        rows.append((source.line(match.start()), SQL_STATUS[source.expression(*spans[0])]))
    for match in SPRING_REPOSITORY.finditer(source.code):
        rows.append((source.line(match.start()), "satisfied"))
    for match in re.finditer(r"@(?:Select|Update|Insert|Delete)\s*\(", source.code):
        spans = source.arguments(match.end() - 1)
        if not spans:
            continue
        if "${" in source.text[spans[0][0]:spans[-1][1]]:
            rows.append((source.line(match.start()), "violated"))
        elif LITERAL.search(source.code[spans[0][0]:spans[-1][1]]):
            rows.append((source.line(match.start()), "satisfied"))
    return unique(rows)


def masked_markup(text):
    """Blank XML/HTML comments, keeping offsets.

    A linear scan: a lazy regex re-scanned the rest of the file for every unclosed
    <!-- in crafted markup. An unclosed comment, as before, stays unmasked."""
    parts, index = [], 0
    while (start := text.find("<!--", index)) >= 0:
        end = text.find("-->", start + 4)
        if end < 0:
            break
        end += 3
        parts += [text[index:start], re.sub(r"[^\n]", " ", text[start:end])]
        index = end
    parts.append(text[index:])
    return "".join(parts)


def markup_line(breaks, index):
    return bisect_right(breaks, index) + 1


def mybatis_mapper(text):
    """MyBatis XML: ${...} is raw text substitution, #{...} a bound parameter."""
    if "<mapper" not in text:
        return []
    masked = masked_markup(text)
    breaks = [m.start() for m in re.finditer("\n", masked)]
    return unique(
        (markup_line(breaks, m.start()), "violated" if m[1] == "$" else "satisfied")
        for m in re.finditer(r"([$#])\{", masked)
    )


def jvm_exec(source):
    rows = []
    for match in re.finditer(r"\bgetRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|(?<![\w.])(?:new\s+)?ProcessBuilder\s*\(", source.code):
        spans = source.arguments(match.end() - 1)
        if not spans:
            continue
        line = source.line(match.start())
        if "exec" in match[0] and len(spans) == 1 and not re.match(
            r"(?:List\s*\.\s*of|Arrays\s*\.\s*asList|listOf|arrayOf|new\s+String\s*\[)", source.code[spans[0][0]:spans[0][1]]
        ):
            # One command string is split on whitespace; built from input it can add arguments.
            kind = source.expression(*spans[0])
            rows.append((line, {"literal": "satisfied", "constructed": "violated"}.get(kind, "unclear")))
            continue
        status = command_status(source, vector_elements(source, spans))
        if status:
            rows.append((line, status))
    return unique(rows)


def jvm_deserialize(source):
    rows = []
    filtered = re.search(r"\b(?:setObjectInputFilter|ObjectInputFilter|resolveClass)\b", source.code)
    for match in re.finditer(r"(?<![\w.])(?:new\s+)?(ObjectInputStream|XMLDecoder)\s*\(", source.code):
        status = "unclear" if match[1] == "ObjectInputStream" and filtered else "violated"
        rows.append((source.line(match.start()), status))
    for match in re.finditer(r"\bSerializationUtils\s*\.\s*deserialize\s*\(|\benableDefaultTyping\s*\(", source.code):
        rows.append((source.line(match.start()), "violated"))
    for match in re.finditer(r"\bactivateDefaultTyping\s*\(", source.code):
        spans = source.arguments(match.end() - 1) or []
        arguments = " ".join(source.code[a:b] for a, b in spans)
        rows.append((source.line(match.start()), "violated" if "LaissezFaireSubTypeValidator" in arguments else "unclear"))
    for match in re.finditer(r"@JsonTypeInfo\s*\(", source.code):
        spans = source.arguments(match.end() - 1) or []
        if any(re.search(r"\bId\s*\.\s*(?:MINIMAL_)?CLASS\b", source.code[a:b]) for a, b in spans):
            rows.append((source.line(match.start()), "violated"))
    return unique(rows)


JVM_TLS = re.compile(
    r"\b(?:NoopHostnameVerifier|AllowAllHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy|"
    r"TrustSelfSignedStrategy|InsecureTrustManagerFactory)\b"
    r"|[Hh]ostnameVerifier\s*[({]\s*\(?[\w\s:?]*,[\w\s:?]*\)?\s*->\s*true\b"
    r"|\bverify\s*\([^()]*SSLSession[^()]*\)\s*(?::\s*Boolean\s*)?(?:\{\s*return\s+true\s*;?\s*\}|=\s*true\b)"
    r"|\bcheckServerTrusted\s*\([^()]*\)\s*(?:throws\s+[\w.,\s]+)?(?:\{\s*\}|=\s*Unit\b)"
)


def jvm_tls(source):
    return unique(
        (source.line(match.start()), "violated")
        for match in JVM_TLS.finditer(source.code)
        if not source.import_line(match.start())
    )


def jvm_random(source):
    rows = []
    for number, line in enumerate(source.code.splitlines(), 1):
        if IMPORT_LINE.match(line) or not identifier_named(line, SECRET_WORDS, SECRET_PAIRS):
            continue
        if re.search(r"\bSecureRandom\b|\bRandomStringUtils\s*\.\s*secure(?:Strong)?\s*\(", line):
            rows.append((number, "satisfied"))
        elif re.search(
            r"(?<![\w.])(?:java\.util\.)?(?:new\s+)?Random\s*\(|\bMath\s*\.\s*random\s*\(|\bThreadLocalRandom\s*\.\s*current\s*\("
            r"|\bRandom\s*\.\s*(?:Default|next\w+)\b|\bRandomStringUtils\s*\.\s*random\w*\s*\(",
            line,
        ):
            rows.append((number, "violated"))
    return rows


def jvm_hash(source):
    rows = []
    lines = source.text.splitlines()
    for number, line in enumerate(source.code.splitlines(), 1):
        if IMPORT_LINE.match(line) or not identifier_named(line, DIGEST_WORDS):
            continue
        match = re.search(r"\bMessageDigest\s*\.\s*getInstance\s*\(", line)
        if match:
            algorithm = re.match(r'\s*"([\w-]+)"', lines[number - 1][match.end():])
            weak = algorithm and algorithm[1].upper().replace("-", "") in {"MD5", "SHA1", "MD2", "MD4", "SHA"}
            rows.append((number, "violated" if weak else "unclear"))
        elif re.search(
            r"\bDigestUtils\s*\.\s*(?:md5|sha1|sha|md2)\w*\s*\(|\bmd5DigestAsHex\s*\(|\bHashing\s*\.\s*(?:md5|sha1)\s*\(", line
        ):
            rows.append((number, "violated"))
    return rows


JVM_JWT = (
    (re.compile(r"\bparseClaimsJwt\s*\(|\bparseUnsecured(?:Claims|Content)\s*\(|\.\s*unsecured\s*\(\s*\)"
                r"|\bJWT\s*\.\s*require\s*\(\s*Algorithm\s*\.\s*none\s*\(|\bPlainJWT\s*\.\s*parse\s*\("), "violated"),
    (re.compile(r"\bJWT\s*\.\s*decode\s*\("), "unclear"),
    (re.compile(r"\bparseClaimsJws\s*\(|\bparseSignedClaims\s*\(|\bverifyWith\s*\(|\bJWT\s*\.\s*require\s*\("
                r"|\bNimbus(?:Reactive)?JwtDecoder\s*\.\s*with(?:JwkSetUri|PublicKey|SecretKey|IssuerLocation)\s*\("
                r"|\b(?:Reactive)?JwtDecoders\s*\.\s*from(?:Issuer|Oidc(?:Issuer)?)Location\s*\("), "satisfied"),
)


def jvm_jwt(source):
    return unique(
        (source.line(match.start()), status)
        for pattern, status in JVM_JWT
        for match in pattern.finditer(source.code)
        if not source.import_line(match.start())
    )


SPRING_AUTHZ = (
    (re.compile(r"\bany(?:Request|Exchange)\s*\(\s*\)\s*\.\s*permitAll\s*\(|\bauthorize\s*\(\s*any(?:Request|Exchange)\s*,\s*permitAll\b"
                r"|\bignoring\s*\(\s*\)\s*\.\s*anyRequest\s*\("), "violated"),
    (re.compile(r"\bany(?:Request|Exchange)\s*\(\s*\)\s*\.\s*(?:authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority"
                r"|hasAnyAuthority|denyAll|access|rememberMe)\s*\("
                r"|\bauthorize\s*\(\s*any(?:Request|Exchange)\s*,\s*(?:authenticated|fullyAuthenticated|denyAll|hasRole|hasAnyRole"
                r"|hasAuthority|hasAnyAuthority)\b"), "satisfied"),
)
CATCH_ALL = re.compile(
    r'\b(?:requestMatchers|antMatchers|mvcMatchers|pathMatchers)\s*\(\s*"/\*\*"\s*\)\s*\.\s*permitAll\s*\('
    r'|\bauthorize\s*\(\s*"/\*\*"\s*,\s*permitAll\b'
)


def spring_authz(source):
    rows = [(source.line(m.start()), status) for pattern, status in SPRING_AUTHZ for m in pattern.finditer(source.code)]
    rows += [(source.line(m.start()), "violated") for m in source.find(CATCH_ALL)]
    return unique(rows)


SPRING_CSRF_DISABLED = re.compile(
    r"\bcsrf\s*\(\s*\)\s*\.\s*disable\s*\(|\bcsrf\s*\(\s*[\w.]*\s*::\s*disable\s*\)"
    r"|\bcsrf\s*\(\s*\(?\s*\w+\s*\)?\s*->\s*\w+\s*\.\s*disable\s*\(\s*\)\s*\)"
    r"|\bcsrf\s*\{\s*(?:it\s*\.\s*)?disable\s*\(\s*\)\s*\}"
)
SPRING_CSRF_ENABLED = re.compile(
    r"\bcsrfTokenRepository\s*\(|\bCookieCsrfTokenRepository\b|\bcsrfTokenRequestHandler\s*\("
    r"|\bcsrf\s*\(\s*Customizer\s*\.\s*withDefaults\s*\(\s*\)\s*\)"
)


def spring_csrf(source):
    rows = []
    # A stateless API keeps no session cookie, so no ambient credential can be forged.
    if not re.search(r"\bSessionCreationPolicy\s*\.\s*STATELESS\b", source.code):
        rows += [(source.line(m.start()), "violated") for m in SPRING_CSRF_DISABLED.finditer(source.code)]
    rows += [
        (source.line(m.start()), "satisfied")
        for m in SPRING_CSRF_ENABLED.finditer(source.code)
        if not source.import_line(m.start())
    ]
    return unique(rows)


SPRING_CREDENTIALS = re.compile(r'\b(?:set)?[Aa]llowCredentials\s*(?:\(\s*true\s*\)|=\s*"?true"?)')
SPRING_ANY_ORIGIN = re.compile(
    r'\b(?:set|add)?[Aa]llowedOriginPatterns?\s*(?:\(\s*|=\s*)(?:(?:List\s*\.\s*of|Arrays\s*\.\s*asList|listOf|mutableListOf'
    r'|Collections\s*\.\s*singletonList)\s*\(\s*)?"\*"'
    r'|@CrossOrigin\s*\([^)]*\boriginPatterns\s*=\s*[\[{]?\s*"\*"'
    r'|\bsetHeader\s*\(\s*"Access-Control-Allow-Origin"\s*,\s*\w+\s*\.\s*getHeader\s*\(\s*"Origin"'
)
SPRING_NAMED_ORIGIN = re.compile(r'\b(?:set)?[Aa]llowedOrigin(?:Pattern)?s\s*\(\s*(?:(?:List\s*\.\s*of|listOf)\s*\(\s*)?"https?://')


def spring_cors(source):
    """Origin patterns reflect any origin; allowedOrigins("*") with credentials is
    rejected by Spring at startup and needs no finding."""
    if not source.find(SPRING_CREDENTIALS):
        return []
    rows = [(source.line(m.start()), "violated") for m in source.find(SPRING_ANY_ORIGIN)]
    rows += [(source.line(m.start()), "satisfied") for m in source.find(SPRING_NAMED_ORIGIN)]
    return unique(rows)


SPRING_WEAK_ENCODER = re.compile(
    r"\b(?:NoOpPasswordEncoder|StandardPasswordEncoder|LdapShaPasswordEncoder|Md4PasswordEncoder|MessageDigestPasswordEncoder)\b"
    r"|\bwithDefaultPasswordEncoder\s*\("
)
SPRING_STRONG_ENCODER = re.compile(r"\b(BCrypt|Argon2|SCrypt|Pbkdf2)PasswordEncoder\b|\b(createDelegatingPasswordEncoder)\s*\(")


def spring_password(source):
    rows = []
    for match in SPRING_WEAK_ENCODER.finditer(source.code):
        if not source.import_line(match.start()):
            rows.append((source.line(match.start()), "violated", "Weak Spring password encoder"))
    for match in source.find(r'"\{noop\}'):
        rows.append((source.line(match.start()), "violated", "Plain-text Spring password"))
    for match in SPRING_STRONG_ENCODER.finditer(source.code):
        if not source.import_line(match.start()):
            name = match[1] or "Delegating"
            rows.append((source.line(match.start()), "satisfied", f"Spring {name} password encoder"))
    return unique(rows)


SENSITIVE_ENDPOINTS = {
    "env", "heapdump", "threaddump", "shutdown", "configprops", "jolokia", "logfile", "loggers",
    "httpexchanges", "httptrace", "sessions", "gateway",
}
EXPOSURE_SETTINGS = (
    ("management.endpoint.shutdown.enabled", {"true"}, "Actuator shutdown enabled"),
    ("management.endpoint.shutdown.access", {"unrestricted"}, "Actuator shutdown enabled"),
    ("management.endpoint.env.show-values", {"always"}, "Environment values shown"),
    ("management.endpoint.configprops.show-values", {"always"}, "Configuration values shown"),
    ("management.security.enabled", {"false"}, "Actuator security disabled"),
    ("spring.h2.console.settings.web-allow-others", {"true"}, "H2 console reachable remotely"),
    ("server.error.include-stacktrace", {"always"}, "Stack traces in error responses"),
)


def properties_settings(text):
    """key=value or key: value lines; a repeated key stays unresolved."""
    values = {}
    for number, line in enumerate(text.splitlines(), 1):
        match = re.fullmatch(r"\s*([A-Za-z0-9_.\[\]-]+)\s*[=:]\s*(.*?)\s*", line)
        if match and not line.rstrip().endswith("\\"):
            values[match[1]] = (None if match[1] in values else match[2], number)
    return values


def spring_exposure(text, properties):
    from score_profiles import scalar_settings

    # The shared reader treats a leading * as a YAML alias; in properties it is a value.
    flat = properties_settings(text) if properties else scalar_settings(text)
    rows = []
    exposed, number = flat.get("management.endpoints.web.exposure.include", (None, None))
    if number is not None:
        if exposed is None or "${" in exposed:
            rows.append((number, "unclear"))
        else:
            items = {item.strip().lower() for item in exposed.split(",")}
            risky = sorted(items & SENSITIVE_ENDPOINTS)
            if "*" in items or risky:
                detail = "All Actuator endpoints exposed" if "*" in items else "Actuator exposes " + ", ".join(risky)
                # A separate management port may be bound internally; that needs review.
                status = "unclear" if "management.server.port" in flat else "violated"
                rows.append((number, status, detail))
            else:
                rows.append((number, "satisfied"))
    for key, unsafe, detail in EXPOSURE_SETTINGS:
        setting, number = flat.get(key, (None, None))
        if number is None:
            continue
        if setting is None or "${" in setting:
            rows.append((number, "unclear"))
        elif setting.strip().lower() in unsafe:
            rows.append((number, "violated", detail))
    return unique(rows)


def spring_template(text):
    """Thymeleaf: th:utext and [(...)] skip HTML escaping; th:text and [[...]] escape."""
    masked = masked_markup(text)
    breaks = [m.start() for m in re.finditer("\n", masked)]
    return unique(
        (markup_line(breaks, m.start()), "violated" if m[1] == "utext" or m[2] == "[(" else "satisfied")
        for m in re.finditer(r"\b(?:data-)?th[:-](utext|text)\s*=|(\[\(|\[\[)\s*\$\{", masked)
    )


# --- Go ------------------------------------------------------------------------


def go_imports(source):
    """{alias: [(import path, line)]} for imports at code positions."""
    found = {}

    def add(alias, path, index):
        if alias is None:
            parts = path.split("/")
            alias = parts[-2] if len(parts) > 1 and re.fullmatch(r"v\d+", parts[-1]) else parts[-1]
        found.setdefault(alias, []).append((path, source.line(index)))

    for match in re.finditer(r"\bimport\s*\(", source.code):
        end = source.closing(match.end() - 1)
        if end is None:
            continue
        for item in re.finditer(r'(?m)^[ \t]*(?:([\w.]+)[ \t]+)?"([^"\n]+)"', source.text[match.end():end]):
            index = match.end() + item.start(2) - 1  # the opening quote
            if source.is_code(index):
                add(item[1], item[2], index)
    for match in source.find(r'\bimport[ \t]+(?:([\w.]+)[ \t]+)?"([^"\n]+)"'):
        add(match[1], match[2], match.start())
    return found


def go_alias(imports, *paths):
    return {alias for alias, rows in imports.items() if any(path in paths for path, _ in rows)}


def alias_pattern(aliases):
    return r"\b(?:" + "|".join(map(re.escape, sorted(aliases))) + r")\s*\.\s*"


def go_exec(source):
    rows = []
    aliases = go_alias(go_imports(source), "os/exec")
    if not aliases:
        return rows
    for match in re.finditer(alias_pattern(aliases) + r"Command(Context)?\s*\(", source.code):
        spans = source.arguments(match.end() - 1)
        status = command_status(source, spans[1:] if match[1] else spans) if spans else None
        if status:
            rows.append((source.line(match.start()), status))
    return unique(rows)


GO_SQL_INDEX = {
    **dict.fromkeys(("Query", "QueryRow", "Exec", "Prepare", "MustExec", "Queryx", "QueryRowx", "NamedExec", "NamedQuery", "Raw"), 0),
    **dict.fromkeys(("QueryContext", "QueryRowContext", "ExecContext", "PrepareContext", "MustExecContext", "QueryxContext",
                     "QueryRowxContext", "NamedExecContext", "NamedQueryContext", "Select", "Get"), 1),
    **dict.fromkeys(("SelectContext", "GetContext"), 2),
}
GO_DB_RECEIVER = re.compile(r"(?i)db|tx|conn|sql|pool|database")


def go_sql(source):
    rows = []
    for match in re.finditer(r"(?:(\w+)\s*)?\.\s*(" + "|".join(GO_SQL_INDEX) + r")\s*\(", source.code):
        receiver, method = match[1] or "", match[2]
        if re.search(r"(?i)stmt|statement", receiver):
            continue  # prepared statements receive bound values, not SQL text
        if receiver and not GO_DB_RECEIVER.search(receiver):
            continue  # e.g. a web context's Query(name) reads a URL parameter
        if not receiver and method in {"Select", "Get", "SelectContext", "GetContext"}:
            continue
        spans = source.arguments(match.end() - 1)
        index = GO_SQL_INDEX[method]
        if not spans or len(spans) <= index:
            continue
        rows.append((source.line(match.start()), SQL_STATUS[source.expression(*spans[index])]))
    return unique(rows)


def go_tls(source):
    return unique(
        (source.line(m.start()), {"true": "violated", "false": "satisfied"}.get(m[1], "unclear"))
        for m in re.finditer(r"\bInsecureSkipVerify\s*(?::|=(?!=))\s*(\w+)", source.code)
    )


def go_random(source):
    imports = go_imports(source)
    checks = [(alias, "violated") for alias in go_alias(imports, "math/rand", "math/rand/v2")]
    checks += [(alias, "satisfied") for alias in go_alias(imports, "crypto/rand")]
    rows = []
    for number, line in enumerate(source.code.splitlines(), 1):
        if checks and identifier_named(line, SECRET_WORDS, SECRET_PAIRS):
            rows += [(number, status) for alias, status in checks if re.search(alias_pattern({alias}) + r"\w+\s*\(", line)]
    return unique(rows)


GO_PASSWORD_KDF = re.compile(
    r"\bbcrypt\s*\.\s*GenerateFromPassword\s*\(|\bargon2\s*\.\s*(?:ID)?Key\s*\(|\bscrypt\s*\.\s*Key\s*\(|\bpbkdf2\s*\.\s*Key\s*\("
)


def go_hash(source):
    imports = go_imports(source)
    weak = go_alias(imports, "crypto/md5", "crypto/sha1")
    other = go_alias(imports, "crypto/sha256", "crypto/sha512")
    rows = []
    for number, line in enumerate(source.code.splitlines(), 1):
        if GO_PASSWORD_KDF.search(line):
            rows.append((number, "satisfied"))
        elif not identifier_named(line, DIGEST_WORDS):
            continue
        elif weak and re.search(alias_pattern(weak) + r"(?:New|Sum)\w*\s*\(", line):
            rows.append((number, "violated"))
        elif other and re.search(alias_pattern(other) + r"(?:New|Sum)\w*\s*\(", line):
            rows.append((number, "unclear"))
    return unique(rows)


def go_jwt(source):
    # Only the accepting side counts; creating an unsigned token (as tests do) does not.
    rows = [(source.line(m.start()), "violated") for m in re.finditer(
        r"\bParseUnverified\s*\(|\breturn\s+[\w.]*UnsafeAllowNoneSignatureType\b", source.code
    )]
    rows += [(source.line(m.start()), "violated") for m in source.find(r'\bWithValidMethods\s*\(\s*\[\]string\s*\{[^}]*"none"')]
    verified = list(re.finditer(r"\bWithValidMethods\s*\(|\.\s*Method\s*\.\s*\(\s*\*\s*\w+\s*\.\s*SigningMethod\w+\s*\)", source.code))
    rows += [(source.line(m.start()), "satisfied") for m in verified]
    aliases = {
        alias for alias, paths in go_imports(source).items()
        if any("golang-jwt/jwt" in path or "dgrijalva/jwt-go" in path for path, _ in paths)
    }
    if aliases and not verified:
        # Without a method check the key function decides; that needs review.
        rows += [(source.line(m.start()), "unclear") for m in re.finditer(alias_pattern(aliases) + r"Parse(?:WithClaims)?\s*\(", source.code)]
    return unique(rows)


def go_html(source):
    aliases = go_alias(go_imports(source), "html/template")
    rows = []
    if not aliases:
        return rows
    for match in re.finditer(alias_pattern(aliases) + r"(?:HTML|HTMLAttr|JS|JSStr|URL|CSS|Srcset)\s*\(", source.code):
        spans = source.arguments(match.end() - 1)
        if spans:
            literal = source.expression(*spans[0]) == "literal"
            rows.append((source.line(match.start()), "satisfied" if literal else "violated"))
    return unique(rows)


GO_CREDENTIALS = re.compile(r'\bAllowCredentials\s*:\s*true\b|"Access-Control-Allow-Credentials"\s*,\s*"true"')
GO_ANY_ORIGIN = re.compile(
    r"\bAllowOrigin(?:Request|VaryRequest)?Func\s*:\s*func\s*\([^)]*\)\s*(?:\(\s*)?bool\b[^{]*\{\s*return\s+true\b"
    r'|\bSet\s*\(\s*"Access-Control-Allow-Origin"\s*,\s*[\w.]*Header\s*\.\s*Get\s*\(\s*"Origin"\s*\)'
)
GO_WILDCARD = re.compile(r'\bAllowedOrigins\s*:\s*\[\]string\s*\{\s*"\*"\s*\}')
GO_NAMED_ORIGIN = re.compile(r'\bAllow(?:ed)?Origins\s*:\s*\[\]string\s*\{\s*"https?://')


def go_cors(source):
    if not source.find(GO_CREDENTIALS):
        return []
    rows = [(source.line(m.start()), "violated") for m in source.find(GO_ANY_ORIGIN)]
    rows += [(source.line(m.start()), "unclear") for m in source.find(GO_WILDCARD)]
    rows += [(source.line(m.start()), "satisfied") for m in source.find(GO_NAMED_ORIGIN)]
    return unique(rows)


def go_pprof(source):
    return unique(
        (line, "violated")
        for rows in go_imports(source).values()
        for path, line in rows
        if path == "net/http/pprof"
    )


# --- Architecture traits ------------------------------------------------------------

# (trait, kind, coordinate prefixes); context for the profile, never score credit.
PACKAGE_TRAITS = (
    ("persistence", "sql", (
        "maven:org.springframework.boot:spring-boot-starter-data-jpa", "maven:org.springframework.boot:spring-boot-starter-jdbc",
        "maven:org.springframework.boot:spring-boot-starter-data-r2dbc", "maven:org.mybatis", "maven:org.jooq",
        "maven:org.hibernate", "maven:com.mysql:", "maven:mysql:", "maven:org.postgresql:", "maven:com.h2database:",
        "maven:org.xerial:sqlite-jdbc", "maven:com.oracle.database.jdbc", "maven:com.microsoft.sqlserver",
        "maven:org.mariadb.jdbc", "maven:org.jetbrains.exposed",
        "go:gorm.io/gorm", "go:github.com/jmoiron/sqlx", "go:github.com/jackc/pgx", "go:github.com/lib/pq",
        "go:github.com/go-sql-driver/mysql", "go:github.com/mattn/go-sqlite3", "go:modernc.org/sqlite", "go:entgo.io/ent",
    )),
    ("persistence", "document", (
        "maven:org.springframework.boot:spring-boot-starter-data-mongodb", "maven:org.mongodb", "go:go.mongodb.org/mongo-driver",
    )),
    ("templates", None, (
        "maven:org.springframework.boot:spring-boot-starter-thymeleaf", "maven:org.springframework.boot:spring-boot-starter-freemarker",
        "maven:org.springframework.boot:spring-boot-starter-mustache", "maven:org.apache.tomcat.embed:tomcat-embed-jasper",
    )),
    ("authentication", "jwt", (
        "maven:io.jsonwebtoken", "maven:com.auth0:java-jwt", "maven:com.nimbusds:nimbus-jose-jwt",
        "maven:org.springframework.boot:spring-boot-starter-oauth2-resource-server",
        "go:github.com/golang-jwt/jwt", "go:github.com/dgrijalva/jwt-go", "go:github.com/lestrrat-go/jwx",
    )),
    ("authentication", "federated", (
        "maven:org.springframework.boot:spring-boot-starter-oauth2-client", "maven:org.keycloak",
        "go:golang.org/x/oauth2", "go:github.com/coreos/go-oidc",
    )),
    ("authentication", "saml", ("maven:org.springframework.security:spring-security-saml2-service-provider",)),
    ("authentication", "session", (
        "maven:org.springframework.session", "go:github.com/gorilla/sessions", "go:github.com/gin-contrib/sessions",
    )),
)
GRADLE_FILES = {"build.gradle", "build.gradle.kts"}


def declared_coordinates(path, text):
    """(ecosystem:coordinate, line) from pom.xml, Gradle build files and go.mod."""
    name = PurePosixPath(path).name
    if name == "pom.xml":
        for match in re.finditer(r"<groupId>\s*([\w.-]{1,200})\s*</groupId>\s*<artifactId>\s*([\w.-]{1,200})\s*</artifactId>", text):
            yield f"maven:{match[1]}:{match[2]}", text.count("\n", 0, match.start()) + 1
    elif name in GRADLE_FILES:
        for number, line in enumerate(text.splitlines(), 1):
            if not line.lstrip().startswith("//"):
                for match in re.finditer(r"""['"]([\w.-]{1,200}):([\w.-]{1,200})(?::[^'"\n]{0,100})?['"]""", line):
                    yield f"maven:{match[1]}:{match[2]}", number
    elif name == "go.mod":
        block = False
        for number, line in enumerate(text.splitlines(), 1):
            line = line.split("//", 1)[0].strip()
            if line.startswith("require ("):
                block = True
            elif block and line == ")":
                block = False
            else:
                match = re.fullmatch(r"(?:require\s+)?([\w.~-]+(?:/[\w.~-]+)+)\s+v\S+", line)
                if match and (block or line.startswith("require ")):
                    yield f"go:{match[1]}", number


def package_traits(path, text):
    """(trait, kind, technology, line) for recognized JVM and Go dependencies."""
    seen = set()
    for coordinate, line in declared_coordinates(path, text):
        if coordinate.endswith("-test"):
            continue  # test starters and helpers, not runtime technology
        for trait, kind, prefixes in PACKAGE_TRAITS:
            # group:artifact names one artifact; a shorter prefix names a group.
            matched = any(
                coordinate == prefix if prefix.count(":") == 2 and not prefix.endswith(":") else coordinate.startswith(prefix)
                for prefix in prefixes
            )
            if matched and (trait, coordinate) not in seen:
                seen.add((trait, coordinate))
                yield trait, kind, coordinate.split(":", 1)[1], line


def source_traits(path, text):
    """Spring Security form login in Java or Kotlin source: a local password login."""
    if PurePosixPath(path).suffix.lower() in JVM_EXTENSIONS:
        try:
            code = brace_code(text, PurePosixPath(path).suffix.lower())
        except SyntaxError:
            return
        match = re.search(r"\bformLogin\s*[({]", code)
        if match:
            yield "authentication", "local-password", "Spring Security form login", code.count("\n", 0, match.start()) + 1


# --- Dispatch ------------------------------------------------------------------

SPRING_CONFIG = re.compile(r"(?:application|bootstrap)(?:-[\w.-]+)?\.(?:properties|ya?ml)")
JVM_KINDS = {
    "jvm-sql": jvm_sql, "jvm-exec": jvm_exec, "jvm-deserialize": jvm_deserialize, "jvm-tls": jvm_tls,
    "jvm-random": jvm_random, "jvm-hash": jvm_hash, "jvm-jwt": jvm_jwt, "spring-authz": spring_authz,
    "spring-csrf": spring_csrf, "spring-cors": spring_cors, "spring-password": spring_password,
}
GO_KINDS = {
    "go-exec": go_exec, "go-sql": go_sql, "go-tls": go_tls, "go-random": go_random, "go-hash": go_hash,
    "go-jwt": go_jwt, "go-html": go_html, "go-cors": go_cors, "go-pprof": go_pprof,
}
KINDS = set(JVM_KINDS) | set(GO_KINDS) | {"spring-exposure", "spring-template"}


def mapper_file(path):
    lowered = path.lower()
    return lowered.endswith(".xml") and ("mapper" in lowered or "mybatis" in lowered)


def template_file(path):
    return path.lower().endswith(".html") and "/templates/" in "/" + path.lower()


def applies(kind, path):
    suffix = PurePosixPath(path).suffix.lower()
    if kind in JVM_KINDS:
        return suffix in JVM_EXTENSIONS or (kind == "jvm-sql" and mapper_file(path))
    if kind in GO_KINDS:
        return suffix in GO_EXTENSIONS
    if kind == "spring-exposure":
        return bool(SPRING_CONFIG.fullmatch(PurePosixPath(path).name))
    if kind == "spring-template":
        return template_file(path)
    return False


def observations(rule, path, text, code):
    kind = rule["kind"]
    suffix = PurePosixPath(path).suffix.lower()
    if kind == "spring-exposure":
        return spring_exposure(text, suffix == ".properties")
    if kind == "spring-template":
        return spring_template(text)
    if kind == "jvm-sql" and suffix == ".xml":
        return mybatis_mapper(text)
    source = Source(text, code)
    rows = (JVM_KINDS.get(kind) or GO_KINDS[kind])(source)
    if source.exhausted:
        rows = unique([*rows, (1, "unclear")])  # the file was not fully inspected
    return rows
