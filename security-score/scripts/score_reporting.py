"""Located observations grouped by path hints, never by assumed runtime trust."""

from collections import Counter
from pathlib import PurePosixPath
import textwrap

from score_calculation import CAPS, COUNTED_INSTANCES, WEIGHTS, calculate, has_unknown
from score_style import Style, safe


# Exclusion reasons that are the score's scope, not a gap in what was read.
OUT_OF_SCOPE = "excluded or unsupported"
TESTS_OR_EXAMPLES = "test or example"
THIRD_PARTY = "minified or third-party bundle"
SCOPE_REASONS = frozenset({OUT_OF_SCOPE, TESTS_OR_EXAMPLES, THIRD_PARTY})


def container_build_file(name):
    """Dockerfile, Dockerfile.<variant>, <variant>.Dockerfile and Containerfile."""
    name = name.lower()
    return not name.endswith(".dockerignore") and (
        name in {"dockerfile", "containerfile"}
        or name.startswith(("dockerfile.", "containerfile."))
        or name.endswith(".dockerfile")
    )


def origin(path):
    parts = PurePosixPath(path).parts
    name = parts[-1].lower() if parts else ""
    # Below Maven/Gradle src/main, directories are package names such as
    # org/example/samples and say nothing about the file's role.
    layout = next(
        (parts[: i + 2] for i in range(len(parts) - 2) if parts[i : i + 2] == ("src", "main")),
        parts,
    )
    lowered = {part.lower() for part in layout}
    if path == "repository-host":
        return "repository-host"
    if lowered & {"test", "tests", "__tests__", "spec", "specs", "cypress", "e2e", "testhelpers", "testutil", "testutils"} or any(
        part.startswith(("test-", "test_", "tests-", "tests_")) for part in lowered
    ) or any(
        token in name for token in (".spec.", ".test.")
    ) or name.endswith("_test.go"):
        return "tests"
    if lowered & {
        "examples",
        "example",
        "fixtures",
        "fixture",
        "__fixtures__",
        "testdata",
        "codefixes",
        "samples",
        "sample",
    }:
        return "examples"
    if lowered & {"assets", "vendor", "third_party", "third-party"} or name.endswith(
        ".min.js"
    ):
        return "assets"
    if (
        lowered
        & {
            ".github",
            ".gitlab",
            "infrastructure",
            "terraform",
            "scripts",
        }
        or name.startswith("dockerfile")
        or name in {".gitlab-ci.yml", ".gitlab-ci.yaml"}
        or name.endswith(".tf")
        or container_build_file(name)
    ):
        return "build"
    return "source"


def source_priority(path):
    """Read declarations and application sources before tests and static assets.

    These hints affect order only: every supported source remains eligible.
    """
    name = PurePosixPath(path).name
    declaration = (
        name
        in {
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "pyproject.toml",
            "pom.xml",
            "Cargo.toml",
            ".gitlab-ci.yml",
        }
        or container_build_file(name)
        or name.startswith("requirements")
    )
    group = {"source": 0, "build": 1, "tests": 2, "examples": 3, "assets": 4}
    return (0 if declaration else 1, group.get(origin(path), 0), path)


def explain(result, findings, checks):
    for row in [*findings, *checks]:
        row["origin"] = origin(row.get("file", ""))
    for finding in findings:
        finding["certainty"] = "static-pattern"
    groups = []
    for group in sorted({row["origin"] for row in [*findings, *checks]}):
        group_findings = [row for row in findings if row["origin"] == group]
        group_checks = [row for row in checks if row["origin"] == group]
        assessment = calculate(group_findings, group_checks)
        groups.append(
            {
                "origin": group,
                "findings": len(group_findings),
                "observed_score": assessment["observed_score"],
                "check_outcomes": dict(Counter(row["status"] for row in group_checks)),
            }
        )
    errors = {}
    for row in checks:
        if row.get("error"):
            errors.setdefault(
                row["file"],
                {
                    "file": row["file"],
                    "origin": row["origin"],
                    "reason": row["error"],
                    "affected_rules": [],
                },
            )["affected_rules"].append(row["rule"])
    result["origin_groups"] = groups
    result["source_errors"] = [errors[path] for path in sorted(errors)]
    result["coverage"]["origin_basis"] = (
        "Path hints only; runtime use is unverified. All observations remain in the assessment."
    )


# Presentation groups only: detection, area arithmetic and the overall score stay
# unchanged. An unassessed topic must never acquire points from technology names.
SUBCATEGORIES = (
    ("repository", "Repository", ("repository-host",)),
    ("authentication", "Authentication", ("authentication", "authorization")),
    ("architecture", "Architecture", ("execution", "injection", "deserialization")),
    ("frontend", "Frontend", ("output", "frontend-policy")),
    ("dependencies", "Dependencies & CI", ("supply-chain",)),
    ("secrets", "Secrets", ("secrets",)),
    ("cryptography", "Cryptography", ("cryptography",)),
    (
        "deployment",
        "Deployment & transport",
        ("hardening", "transport", "infrastructure"),
    ),
    ("ai", "AI & agents", ("ai",)),
)

POSITIVE_REASONS = {
    "PY-EXEC": "Data-only parsing with ast.literal_eval",
    "PY-SHELL": "Process started from an argument list without a shell",
    "PY-SQL": "Literal SQL text passed to a query call",
    "PY-YAML": "Safe YAML loader used",
    "PY-DEBUG": "Debug mode explicitly disabled",
    "PY-DEPENDENCIES": "Requirement pinned",
    "JS-EVAL": "Data-only parsing with JSON.parse",
    "JS-SQL": "Literal SQL text passed to a query call",
    "NPM-SOURCES": "Git dependency pinned to a full commit",
    "IAC-ACTION": "Action pinned to a full commit or digest",
    "IAC-IMAGE": "Base image pinned by digest",
    "HOST-DEFAULT-BRANCH-PROTECTION": "Default branch protection reported enabled",
    "HOST-REQUIRED-REVIEWS": "Required reviews reported enabled",
    "HOST-SECRET-SCANNING": "Secret scanning reported enabled",
    "HOST-DEPENDABOT-SECURITY-UPDATES": "Dependency security updates reported enabled",
    "HOST-SUCCESSFUL-PIPELINE-BEFORE-MERGE": "Successful pipeline required before merge",
    "HOST-SECURITY-SCANNING": "Security scanning reported enabled",
    "IAC-USER": "Non-root container user declared",
    "PY-TLS": "Certificate verification explicitly enabled",
    "JS-TLS": "Certificate verification explicitly enabled",
    "NPM-LOCK": "Manifest matches a recognized dependency lock",
    "CI-PERMISSIONS": "Read-only workflow permissions declared",
    "WEB-CSP": "CSP declaration meets the bundled policy checks",
    "WEB-HEADERS": "Security headers declared",
    "JS-HTML": "Text assigned through textContent",
    "FRONTEND-BINDING": "Framework text binding recognized",
    "PY-JWT": "Token verification restricted to listed algorithms",
    "JS-JWT": "Token verification restricted to listed algorithms",
    "PY-RANDOM": "Cryptographic random source for a named secret",
    "JS-RANDOM": "Cryptographic random source for a named secret",
    "IAC-PRIVILEGED": "Container privileges explicitly restricted",
    "IAC-ADD-URL": "Remote build input pinned by checksum or commit",
    "IAC-HARDENING": "Container hardening declared",
    "HOST-SIGNED-COMMITS": "Signed commits required by a ruleset",
    "REPO-SECURITY-POLICY": "Security policy present",
    "DEP-UPDATE-CONFIG": "Dependency update configuration present",
    "TF-LOCK": "Terraform dependency lock present",
    "CI-RELEASE-INTEGRITY": "Release integrity steps declared",
    "CI-CLOUD-OIDC": "Cloud login through OIDC without a stored key",
    "CI-FROZEN-INSTALL": "Install restricted to the lockfile",
    "CI-GITLAB-IMAGE": "CI image pinned by digest",
    "CI-GITLAB-INCLUDE": "CI include pinned to a commit",
    "NPM-LOCK-SOURCES": "Lockfile entries from the usual registry with integrity",
    "DEP-SOURCES": "Dependency source uses HTTPS or a full commit",
    "PASSWORD-HASH": "Password hashed with a recognized password hash",
    "JS-COOKIE": "Cookie flag enabled",
    "JS-CORS": "Credentialed CORS limited to HTTPS origins",
    "WEB-SETTINGS": "Session or host setting restricted",
    "TF-PUBLIC-RESOURCE": "Public access explicitly restricted",
    "TF-MODULE-PIN": "Terraform module pinned to a commit or exact version",
    "AUTH-SSO": "Federated authentication usage (configuration only)",
    "AUTH-OAUTH-IMPLICIT": "OAuth response requests an authorization code",
    "AUTH-OAUTH-PASSWORD": "OAuth grant avoids the password grant",
    "AUTH-OAUTH-PKCE": "PKCE challenge uses S256",
    "AUTH-SAML-VALIDATION": "SAML audience or time validation configured",
    "TLS-USAGE": "TLS usage (configuration only)",
    "TLS-CERTIFICATE": "TLS certificate or trust material (configuration only)",
    "PY-TLS-CONTEXT": "Client certificate or hostname verification enabled",
}

HOST_REASONS = {
    "HOST-DEFAULT-BRANCH-PROTECTION": "Default branch protection reported disabled",
    "HOST-REQUIRED-REVIEWS": "Required reviews reported disabled",
    "HOST-SECRET-SCANNING": "Secret scanning reported disabled",
    "HOST-DEPENDABOT-SECURITY-UPDATES": "Dependency security updates reported disabled",
    "HOST-SUCCESSFUL-PIPELINE-BEFORE-MERGE": "Successful pipeline not required before merge",
    "HOST-SECURITY-SCANNING": "Security scanning reported disabled",
}


def area_index(row):
    return row["score"] if row["score"] is not None else row.get("observed_score")


def subcategories(result):
    """Use the lowest recognized area index in each topic, never a fresh score."""
    definitions = list(SUBCATEGORIES)
    mapped = {area for _, _, areas in definitions for area in areas}
    # Retain future catalog areas rather than silently dropping their evidence.
    definitions.extend(
        (row["area"], row["area"].replace("-", " ").capitalize(), (row["area"],))
        for row in result["areas"]
        if row["area"] not in mapped | {"coverage"}
    )
    topics = []
    for identity, title, areas in definitions:
        rows = [row for row in result["areas"] if row["area"] in areas]
        values = [area_index(row) for row in rows]
        topics.append(
            {
                "id": identity,
                "title": title,
                "areas": areas,
                "rows": rows,
                "index": min(
                    (value for value in values if value is not None), default=None
                ),
                "findings": [row for row in result["findings"] if row["area"] in areas],
                "checks": [row for row in result["checks"] if row["area"] in areas],
            }
        )
    return topics


def location(row):
    if row["file"] == "repository-host":
        return "host API"
    line = row.get("line")
    if line is None:
        line = next(
            (
                item["line"]
                for item in row.get("locations", [])
                if item["status"] == "satisfied"
            ),
            None,
        )
    return safe(row["file"]) + (f":{line}" if line is not None else "")


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
COVERAGE_STATUS = {
    "scored": "complete",
    "partial": "some checks inconclusive",
    "incomplete": "scan incomplete",
    "undetermined": "no recognized evidence",
}
LABEL_WIDTH = 8
TEXT_INDENT = " " * (2 + LABEL_WIDTH + 2)


def plural(count, noun):
    return f"{count} {noun}" + ("" if count == 1 else "s")


def wrapped(text, width, indent, first=None):
    return textwrap.wrap(
        text,
        width=width,
        initial_indent=indent if first is None else first,
        subsequent_indent=indent,
        break_long_words=False,
        break_on_hyphens=False,
    ) or [indent]


def note(style, text, indent="  "):
    """A dimmed explanatory line, wrapped to the terminal."""
    return [style.paint(line, "dim") for line in wrapped(text, style.width, indent)]


def entry(style, tag, text, detail, *, suffix=""):
    """Tag column, then a wrapped description and a dimmed rule/location line."""
    lines = wrapped(text + suffix, style.width, TEXT_INDENT)
    remaining = len(suffix)
    for index in range(len(lines) - 1, -1, -1):
        if remaining <= 0:
            break
        length = min(remaining, len(lines[index]) - len(TEXT_INDENT))
        if length:
            lines[index] = lines[index][:-length] + style.paint(lines[index][-length:], "dim")
        remaining -= length + 1  # A wrap consumes the separating space.
    lines[0] = "  " + tag + "  " + lines[0][len(TEXT_INDENT) :]
    lines += [
        style.paint(line, "dim") for line in wrapped(detail, style.width, TEXT_INDENT)
    ]
    return lines


def arithmetic(row):
    """Spell out an area index from the breakdown that produced it."""
    deduction, index = row["deduction"], area_index(row)
    if deduction > 100:
        return f"100 - {deduction}, floored at 0"
    text = f"100 - {deduction} = {100 - deduction}"
    if index == 100 - deduction:
        return text
    severity = next(
        item["severity"] for item in row["breakdown"] if item["severity_cap"] == index
    )
    return f"{text}, capped at {index} by a {severity} finding"


def score_explanation(style, topic):
    rows = [row for row in topic["rows"] if row["breakdown"]]
    if len(rows) == 1:
        return note(style, f"Score: {arithmetic(rows[0])}")
    if not rows:
        return []
    sums = "; ".join(
        f"{row['area'].replace('-', ' ')} {arithmetic(row)}" for row in rows
    )
    return note(style, f"Score: {sums}. The lowest area counts.")


def score_legend():
    """State the formula from the same catalog values the arithmetic uses."""
    weights = ", ".join(f"{name} {points}" for name, points in WEIGHTS.items())
    caps = ", ".join(f"{name} {limit}" for name, limit in CAPS.items())
    return (
        f"Each area starts at 100 and loses points per occurrence, at most "
        f"{COUNTED_INSTANCES} per rule: {weights}. The worst severity also limits "
        f"the score: {caps}. OK lines add no points. A topic shows its lowest area, "
        "the repository score the lowest of all. "
        "Every finding and the calculation: --json."
    )


def topic_examples(style, topic):
    lines = []
    findings = topic["findings"]
    if findings:
        points = Counter()
        for row in topic["rows"]:
            for item in row["breakdown"]:
                points[item["rule"]] += item["deduction"]
        groups = {}
        for finding in findings:
            groups.setdefault(finding["rule"], []).append(finding)
        ranked = sorted(
            groups.items(),
            key=lambda pair: (
                SEVERITY_ORDER[pair[1][0]["severity"]],
                -len(pair[1]),
                pair[0],
            ),
        )
        for rule, matches in ranked[:3]:
            first = min(
                matches, key=lambda row: (source_priority(row["file"]), row["line"])
            )
            more = f" (+{len(matches) - 1} more)" if len(matches) > 1 else ""
            lines += entry(
                style,
                style.tag(first["severity"], LABEL_WIDTH),
                f"{safe(HOST_REASONS.get(rule, first['title']))} (-{points[rule]})",
                f"{rule} {style.dot} {location(first)}{more}",
            )
        if len(ranked) > 3:
            hidden = sum(points[rule] for rule, _ in ranked[3:])
            lines += note(
                style,
                f"+{len(ranked) - 3} more finding types (-{hidden}); every occurrence is in --json.",
            )
    # Positive evidence follows the findings; it never offsets them in the index.
    positive = {}
    for row in sorted(
        (row for row in topic["checks"] if row["status"] == "satisfied"),
        key=lambda row: (source_priority(row["file"]), row["rule"]),
    ):
        positive.setdefault(row["rule"], []).append(row)
    for rule, rows in list(positive.items())[:2]:
        count = sum(
            sum(item["status"] == "satisfied" for item in row.get("locations", [])) or 1
            for row in rows
        )
        more = f" (+{count - 1} more)" if count > 1 else ""
        reason = POSITIVE_REASONS.get(rule, f"Positive evidence recognized by {rule}")
        details = sorted(
            {
                item["detail"]
                for row in rows
                for item in row.get("locations", [])
                if "detail" in item
            }
        )
        if details:
            reason += ": " + ", ".join(details)
        lines += entry(
            style,
            style.paint(f"{'OK':<{LABEL_WIDTH}}", "green"),
            reason,
            f"{rule} {style.dot} {location(rows[0])}{more}",
        )
    if not findings and not positive:
        lines += note(
            style,
            "No recognized token, cookie or password hash check; login flows and access control are not assessed."
            if topic["id"] == "authentication" and not topic["checks"]
            else "No recognized control evidence from the available checks.",
        )
    return lines


def topic_header(style, topic, width):
    title = style.paint(f"{topic['title']:<{width}}", "bold")
    index = topic["index"]
    if index is None:
        return f"{title}  " + style.paint("not assessed", "dim")
    score = style.paint(f"{index:>3}/100", style.band(index), "bold")
    count = len(topic["findings"])
    unclear = any(has_unknown(row) for row in topic["checks"])
    if count:
        summary = plural(count, "finding")
    elif topic["checks"]:
        summary = "no findings" + ("; some checks unclear" if unclear else "")
    else:
        summary = ""
    return f"{title}  {score}  {style.bar(index)}  " + style.paint(summary, "dim")


PROFILE_LABELS = {
    "local-password": "local passwords",
    "federated": "SSO (OIDC/OAuth)",
    "saml": "SSO (SAML)",
    "jwt": "JWT",
    "session": "server sessions",
    "sql": "SQL",
    "document": "document store",
}
LOGIN_LABELS = {
    "both": "SSO and passwords",
    "sso": "SSO (no password login recognized)",
    "password": "passwords (no SSO recognized)",
}
CLOUD_LOGIN_LABELS = {"oidc": "OIDC", "stored-key": "stored key"}


def identity_profile(style, architecture, *, concise=False):
    providers = architecture.get("identity_providers", [])
    grants = architecture.get("oauth_grants", [])
    if not providers and not grants:
        return []

    def limited(values):
        values = list(dict.fromkeys(values))
        return "; ".join(values[:3]) + (
            f"; +{len(values) - 3} more" if len(values) > 3 else ""
        )

    servers = limited(
        f"{safe(row['technology'])}: {safe(row.get('url') or row['server'] or 'unresolved server')} ({safe(row['endpoint'])}, {location(row)})"
        for row in providers
    )
    flows = limited(
        f"{safe(row['grant_type'])} ({safe(row['evidence'])}, {safe(row['server'] or 'server unresolved')}, {location(row)})"
        + (f", PKCE {safe(row['pkce_method'])}" if row.get("pkce_method") else "")
        for row in grants
    )
    return profile_rows(
        style,
        (("SSO servers", servers), ("OAuth grants", flows)),
        "Identity profile",
        concise=concise,
    )


def compact_ai_profile(style, found):
    """Decision-useful declarations; full locations and options stay in checks."""
    def limited(values, limit=3):
        values = list(dict.fromkeys(safe(value) for value in values))
        return ", ".join(values[:limit]) + (f", +{len(values) - limit} more" if len(values) > limit else "")

    def names(kind):
        return [name.removesuffix(" (declared)") for name, _, _ in found.get(kind, [])]

    def resolved(values):
        return [value for value in values if not value.startswith("unresolved") and not value.endswith("(unresolved)")]

    code_models = limited(resolved(names("model")))
    config_models = limited(resolved(names("configured model")))
    unknown_model = "not resolved" if not code_models and not config_models and (
        found.get("model") or found.get("configured model")
    ) else ""
    api = "; ".join(value for value in (
        limited(names("provider API")), limited(resolved(names("model endpoint"))),
    ) if value)

    limit_labels = {
        "max_tokens": "output tokens", "max_completion_tokens": "output tokens",
        "max_output_tokens": "output tokens", "maxTokens": "output tokens",
        "maxOutputTokens": "output tokens", "maxSteps": "steps",
    }
    limits, policies = [], []
    for name, _, _ in found.get("call options", []):
        for option in name.split(", "):
            key, _, value = option.partition("=")
            if key in limit_labels and value.isascii() and value.isdecimal():
                limits.append(f"{limit_labels[key]} {value}")
            elif key == "stopWhen":
                steps = value.removeprefix("stepCountIs(").removesuffix(")")
                if steps.isascii() and steps.isdecimal() and value == f"stepCountIs({steps})":
                    limits.append(f"steps {steps}")
            elif key in {"tool_choice", "toolChoice"} and value in {"auto", "none", "required", "any"}:
                policies.append(f"choice {value}")
            elif key == "parallel_tool_calls" and value in {"true", "false"}:
                policies.append(f"parallel calls {value}")

    return profile_rows(style, (
        ("Model (config)", config_models),
        ("Model (code)", code_models),
        ("Model", unknown_model),
        ("API", api),
        ("Limits", limited(limits)),
        ("Tools", limited(names("tool"), 6)),
        ("Tool policy", limited(policies)),
        ("Agent config", limited(path for _, path, _ in found.get("agent configuration", []))),
    ), "AI profile", concise=True)


def ai_profile(style, checks, *, concise=False):
    """Declared models, provider APIs, calls, tools and agent configuration; no score credit."""
    found = {}
    for check in checks:
        if check["rule"] != "AI-INTEGRATION":
            continue
        for row in check.get("locations", []):
            kind, _, name = row.get("detail", "").partition(": ")
            found.setdefault(kind, []).append((name, check["file"], row["line"]))
    if not found:
        return []
    if concise:
        return compact_ai_profile(style, found)

    def limited(values, limit=3):
        values = list(dict.fromkeys(values))
        return ", ".join(values[:limit]) + (f", +{len(values) - limit} more" if len(values) > limit else "")

    def calls(kind):
        return limited(f"{safe(name)} ({safe(path)}:{line})" for name, path, line in found.get(kind, []))

    def files(kind):
        return limited(safe(path) for _, path, _ in found.get(kind, []))

    tools = found.get("tool", [])
    tool_text = limited((safe(name) for name, _, _ in tools), 6)
    if tools:
        tool_text += f" ({safe(tools[0][1])}:{tools[0][2]})"
    return profile_rows(
        style,
        (
            ("Provider APIs", calls("provider API")),
            ("Models", calls("model")),
            ("Configured models", calls("configured model")),
            ("Model endpoints", calls("model endpoint")),
            ("Model calls", calls("model call")),
            ("Call options", calls("call options")),
            ("Tools", tool_text),
            ("SDK imports", files("import")),
            ("Agent config", files("agent configuration")),
        ),
        "AI profile",
        concise=concise,
    )


def architecture_profile(style, architecture, *, concise=False):
    """Recognized traits as context; 'none recognized' is no proof of absence."""
    if "sql_queries" not in architecture:
        if concise:
            return []
        return note(
            style, "Profile unavailable: architecture observation did not complete."
        )

    def technology(row):
        # The Maven group adds length, not information; structured output keeps it.
        name = safe(row["technology"])
        return name.rpartition(":")[2] if concise else name

    def grouped(groups):
        return ", ".join(
            f"{label} ({', '.join(sorted({technology(row) for row in rows}))})"
            for label, rows in groups
            if rows
        )

    def by(trait, key):
        rows = architecture.get(trait, [])
        return [
            (label, [row for row in rows if row.get(key) == kind])
            for kind, label in PROFILE_LABELS.items()
        ]

    sql = architecture["sql_queries"]
    calls = plural(sql["calls"], "query call")
    if sql["status"] == "constructed":
        unresolved = f", {sql['unresolved']} unresolved" if sql["unresolved"] else ""
        queries = (
            f"concatenated or interpolated in {sql['constructed']} of {calls}"
            f"{unresolved} ({location(sql['example'])})"
        )
    elif sql["status"] == "unresolved":
        queries = f"query text unresolved in {sql['unresolved']} of {calls}"
    elif sql["status"] == "literal":
        queries = f"literal query text in {calls}"
    else:
        queries = ""
    if concise and sql["status"] == "constructed":
        queries = f"{sql['constructed']} of {calls} construct SQL text ({location(sql['example'])})"
    elif concise and sql["status"] == "unresolved":
        queries = calls
    first_hash = {}
    for row in sorted(
        architecture.get("password_hashing", []),
        key=lambda row: row["status"] != "violated",
    ):
        first_hash.setdefault(row["technology"], row)
    password_hash = ", ".join(
        f"{safe(name)} ({location(row)})" for name, row in first_hash.items()
    )
    rows = (
        ("Login", LOGIN_LABELS.get(architecture.get("login"), "")),
        ("Password hash", password_hash),
        ("Authentication", grouped(by("authentication", "mechanism"))),
        (
            "Frontend",
            grouped(
                (
                    ("single-page app", architecture.get("frontend", [])),
                    ("server-side templates", architecture.get("templates", [])),
                )
            ),
        ),
        ("Persistence", grouped(by("persistence", "kind"))),
        ("SQL queries", queries),
        (
            "Deployment",
            ", ".join(
                sorted(
                    {
                        safe(row["technology"])
                        for row in architecture.get("deployment", [])
                    }
                )
            ),
        ),
        (
            "Cloud login",
            ", ".join(
                sorted(
                    {
                        f"{safe(row['technology'])}: {CLOUD_LOGIN_LABELS[row['method']]}"
                        for row in architecture.get("cloud_login", [])
                    }
                )
            ),
        ),
    )
    return profile_rows(style, rows, concise=concise)


def profile_rows(style, rows, title="Profile", *, concise=False, indent=2, value_style=None):
    """Located context rows; lists retain explicit continuation boundaries."""
    if concise:
        rows = [(label, text) for label, text in rows if text]
    if not rows:
        return []
    heading = f"{title}:" if concise else f"{title} (context only, adds no score credit):"
    lines = [style.paint(line, "bold") for line in wrapped(
        heading, style.width, " " * indent,
    )]
    label_width = max(16, max(len(label) + 2 for label, _ in rows))
    content_indent = " " * (indent + 2 + label_width)
    for label, text in rows:
        parts = text if isinstance(text, list) else [text or "none recognized"]
        first = " " * (indent + 2) + f"{label:<{label_width}}"
        for index, part in enumerate(parts):
            row = wrapped(part, style.width, content_indent,
                          first if index == 0 else content_indent)
            if index == 0:
                value = row[0][len(first):]
                row[0] = (" " * (indent + 2)
                          + style.paint(f"{label:<{label_width}}", "dim")
                          + (style.paint(value, value_style) if value_style else value))
            if value_style:
                start = 1 if index == 0 else 0
                row[start:] = [style.paint(line, value_style) for line in row[start:]]
            lines += row
    return lines


def dependency_profile(style, architecture, *, concise=False):
    """Lockfiles, exact versions and update tools, shown once a project has any."""

    def names(trait):
        return ", ".join(
            sorted({safe(row["technology"]) for row in architecture.get(trait, [])})
        )

    versions = ", ".join(
        f"{row['ecosystem']} {row['exact']} of {row['direct']}"
        for row in architecture.get("exact_versions", [])
    )
    rows = (
        ("Lockfile", names("lockfiles")),
        ("Exact versions", versions and f"{versions} direct dependencies"),
        ("Updates", names("dependency_updates")),
        ("Artifact repositories", "; ".join(
            f"{safe(row['url'])} ({safe(row['ecosystem'])}, {safe(row['evidence'])}, {location(row)})"
            for row in architecture.get("artifact_repositories", [])[:6]
        )),
    )
    if concise and architecture.get("supply_chain"):
        rows = [row for row in rows if row[0] != "Lockfile"]
    return profile_rows(style, rows, concise=concise) if any(text for _, text in rows) else []


SUPPLY_CHAIN_LABELS = {
    "node-lockfiles": ("Lockfile", {"observed": "Found"}),
    "node-lock-consistency": ("Manifest and lock", {"supported": "Consistent", "weakness": "Inconsistent"}),
    "node-locked-install": ("Locked installation", {"supported": "Declared in CI or container build"}),
    "node-artifact-integrity": ("Artifact hashes", {"supported": "Declared for inspected registry artifacts"}),
    "node-lifecycle-scripts": ("Install scripts", {"observed": "Declared; behavior requires review"}),
    "python-lockfiles": ("Lockfile", {"observed": "Found"}),
    "python-version-pins": ("Exact versions", {"supported": "Pinned requirements", "weakness": "Includes unpinned requirements"}),
    "python-artifact-hashes": ("Artifact hashes", {"supported": "Declared for inspected requirements"}),
    "python-locked-install": ("Locked installation", {"supported": "Hash-enforced or locked install declared"}),
    "gradle-lockfiles": ("Lockfile", {"observed": "Found"}),
    "gradle-locked-resolution": ("Locked resolution", {"supported": "All configurations locked"}),
    "gradle-artifact-integrity": ("Artifact hashes", {"supported": "Verification metadata present"}),
}


def supply_chain_profile(style, architecture):
    lines = []
    for profile in architecture.get("supply_chain", []):
        rows = []
        for control in profile["controls"]:
            selected = SUPPLY_CHAIN_LABELS.get(control["criterion"])
            if selected is None:
                continue
            label, statuses = selected
            text = statuses.get(control["status"], "Not assessed")
            locations = control.get("locations", [])
            if control["status"] in statuses and locations:
                text += f" ({location(locations[0])})"
            rows.append((label, text))
        lines += profile_rows(style, rows, f"{safe(profile['ecosystem'])} dependency checks", concise=True)
    return lines


def compose_value(key, value, display):
    if isinstance(value, dict) and key == "image":
        pin = "digest pinned" if value["immutable_digest"] else "digest not declared"
        return safe(value["reference"]) + f" ({pin})"
    if key == "ports" and isinstance(value, list):
        ports = []
        for item in value:
            if not isinstance(item, dict):
                ports.append("unresolved")
                continue
            host = item.get("host_ip", "bind unspecified")
            published = item.get("published", "dynamic port")
            ports.append(f"{safe(host)}:{safe(published)} -> {safe(item['target'])}/{safe(item['protocol'])} ({safe(item['binding'])})")
        return "; ".join(ports) or "explicitly empty"
    if key == "volumes" and isinstance(value, list):
        mounts = []
        for item in value:
            if not isinstance(item, dict):
                mounts.append("unresolved")
                continue
            access = "read-only" if item['read_only'] is True else "writable" if item['read_only'] is False else "read-only setting " + safe(item['read_only'])
            socket = "; Docker socket" if item['docker_socket'] is True else "; Docker socket unresolved" if item['docker_socket'] == "unresolved" else ""
            mounts.append(f"{safe(item['type'])} {safe(item.get('source', 'source unspecified'))} -> {safe(item.get('target', 'target unresolved'))} ({access}{socket})")
        return "; ".join(mounts) or "explicitly empty"
    return display(value)


def compose_profile(style, architecture, limit=3):
    """Readable per-service declarations, independent of rating evidence."""
    profile = architecture.get("compose", {})
    services = [service for service in profile.get("services", [])
                if service.get("properties") or service.get("unresolved")]
    if not profile.get("files") or not (services or profile.get("gaps")):
        return []
    lines = [style.paint("  Compose service profiles:", "bold")]

    def display(value):
        if value is True:
            return "true"
        if value is False:
            return "false"
        if isinstance(value, dict):
            return ", ".join(f"{safe(key)}={display(item)}" for key, item in value.items()) or "none declared"
        if isinstance(value, list):
            return "; ".join(display(item) for item in value) or "explicitly empty"
        return safe(value)

    groups = (
        ("Image", ("image",)),
        ("Ports", ("ports",)),
        ("Networks", ("networks", "network_mode", "pid", "ipc")),
        ("Privileges", ("user", "privileged", "cap_add", "cap_drop", "security_opt", "use_api_socket")),
        ("Filesystem", ("read_only", "volumes")),
        ("Operations", ("cpus", "mem_limit", "pids_limit", "healthcheck", "restart", "init", "deploy")),
    )
    files = {}
    for service in services[:limit]:
        files.setdefault(service["file"], []).append(service)
    for path, file_services in files.items():
        lines += [style.paint(line, "bold") for line in wrapped(
            safe(path), style.width, "    ",
        )]
        for service in file_services:
            rows = []
            for label, keys in groups:
                properties = service["properties"]
                declared = [f"{key}: {compose_value(key, properties[key]['value'], display)} (line {properties[key]['line']})" for key in keys if key in properties]
                if declared:
                    rows.append((label, "; ".join(declared)))
            for reason in service.get("unresolved", []):
                rows.append(("Unresolved", safe(reason)))
            title = f"{safe(service['service'])} (line {service['line']})"
            lines += profile_rows(style, rows, title, concise=True, indent=6)
    if len(services) > limit:
        lines += note(style, f"+{len(services) - limit} service declarations in JSON/YAML")
    for gap in profile.get("gaps", [])[:limit]:
        lines += note(style, f"Unresolved: {safe(gap['reason'])} ({location(gap)})")
    if len(profile.get("gaps", [])) > limit:
        lines += note(style, f"+{len(profile['gaps']) - limit} Compose profile gaps in JSON/YAML")
    lines += note(style, profile.get("interpretation", "Compose declarations give no score credit."))
    return lines


def infrastructure_profile(architecture, limit=20):
    """Declared cloud/IaC context; do not promote inventory to runtime assurance."""
    lines = []
    iac = architecture.get("iac", {})
    technologies = {row["technology"] for row in architecture.get("deployment", [])}
    technologies.update(row["technology"] for row in iac.get("providers", []))
    technologies.update(row["technology"] for row in iac.get("resources", []))
    if technologies:
        lines.append("Declared deployment targets: " + ", ".join(sorted(technologies)))
    for provider in iac.get("providers", []):
        if provider["region"]:
            lines.append(f"  {safe(provider['technology'])} region: {safe(provider['region'])} ({location(provider)})")
    for row in iac.get("resources", [])[:limit]:
        detail = "; ".join(f"{safe(key)}: {safe(value)}" for key, value in row["properties"].items())
        lines.append(f"  {safe(row['technology'])} {safe(row['category'])}: {safe(row['type'])} ({row['mode']}, {location(row)})" + (f" · {detail}" if detail else ""))
    if len(iac.get("resources", [])) > limit:
        lines.append(f"  +{len(iac['resources']) - limit} resource declarations in JSON/YAML")
    for row in iac.get("state_backends", []):
        lines.append(f"Terraform state backend: {safe(row['type'])} · encryption {row['encryption']} · locking {row['locking']} ({location(row)})")
    for row in architecture.get("cloud_login", []):
        lines.append(f"Cloud CI identity: {safe(row['technology'])} · {safe(row['method'])} ({location(row)})")
    return lines


RISK_LABELS = (
    ("dependency", "Dependencies"),
    ("runtime", "Runtimes"),
    ("crypto", "Crypto & TLS"),
    ("content", "Legacy content"),
)


def counted(rows, name, count, limit=6):
    """'TypeScript 412, Python 3' with the remainder as a count."""
    shown = [f"{safe(row[name])} {row[count]}" for row in rows[:limit]]
    if len(rows) > limit:
        shown.append(f"+{len(rows) - limit} more")
    return ", ".join(shown)


def file_row(files):
    origins = ", ".join(
        f"{count} {safe(name)}" for name, count in files["by_origin"].items()
    )
    text = (
        f"{files['listed']} listed ({origins}), "
        f"{files['read']} read, {files['lines']} lines read"
    )
    return text if files["listing_complete"] else text + "; listing cut short"


def history_rows(history, *, width=None):
    if "unavailable" in history:
        reason = f"unavailable: {safe(history['unavailable'])}"
        return (("Branches", reason), ("Commits", reason))
    summary = (
        f"last {plural(history['commits'], 'commit')} on {safe(history['ref'])}: "
        f"{history['with_request_marker']} with a pull/merge request marker, "
        f"{plural(history['other_merges'], 'other merge')}, "
        f"{history['without_marker']} without marker; "
        f"{plural(history['authors'], 'author')}"
    )
    if history["latest_commit"]:
        summary += f"; latest {safe(history['latest_commit'])}"
    if width is not None:
        merges = history["other_merges"]
        parts = [
            f"last {plural(history['commits'], 'commit')} on {safe(history['ref'])}: "
            f"{history['with_request_marker']} with a pull/merge request marker"
            + (f", {plural(merges, 'other merge')}" if merges else ""),
            plural(history["authors"], "author")
            + (f", latest {safe(history['latest_commit'])}" if history["latest_commit"] else ""),
        ]
        joined = "; ".join(parts)
        summary = joined if len(joined) <= width else [parts[0] + ";", parts[1]]
    branches = history["branches"]
    return (
        ("Branches", "" if branches is None else str(branches)),
        ("Commits", summary),
    )


def risk_rows(risks):
    rows = []
    for category, label in RISK_LABELS:
        entries = []
        for row in risks:
            if row["category"] == category:
                more = row["occurrences"] - 1
                extra = f", +{more} more" if more else ""
                entries.append(
                    f"{safe(row['technology'])}: {safe(row['reason'])} "
                    f"({location(row)}{extra})"
                )
        if entries:
            rows.append((label, "; ".join(entries)))
    return rows


def stack_row(rows, limit=8):
    """'Angular 22 (frontend/)'; a manifest in the repository root needs no location."""
    shown = []
    for row in rows[:limit]:
        text = safe(row["name"]) + (f" {safe(row['version'])}" if row["version"] else "")
        folder = str(PurePosixPath(row["file"]).parent)
        more = row["occurrences"] - 1
        if folder != "." or more:
            place = "root" if folder == "." else f"{safe(folder)}/"
            text += f" ({place}{f', +{more} more' if more else ''})"
        shown.append(text)
    if len(rows) > limit:
        shown.append(f"+{len(rows) - limit} more")
    return ", ".join(shown)


def stack_sections(style, overview, stack, runtimes, routes):
    """The technology stack first, then the code; gaps appear only where there are some."""

    def names(rows):
        return ", ".join(safe(name) for name in rows)

    frontend, backend = stack_row(stack["frontend"]), stack_row(stack["backend"])
    known = frontend or backend
    route_summary, route_methods, route_kinds = routes
    if not overview.get("routes", {}).get("total"):
        # A bare zero reads like an application without endpoints.
        route_summary = (
            "none recognized; may be generated or declared in a form the tool does not read"
            if backend else ""
        )
    libraries = [
        f"{side.capitalize()}: {names(rows)}"
        for side, rows in stack["security_libraries_by_side"].items() if rows
    ]
    gaps = [f"{safe(name)} (no rules)" for name in stack["languages_without_rules"]]
    gaps += [f"{safe(name)} routes" for name in stack["routes_not_read"]]
    files = overview["files"]
    return profile_rows(
        style,
        (
            ("Frontend", frontend or (known and "none recognized")),
            ("Backend", backend or (known and "none recognized")),
            ("Databases", names(stack["databases"])),
            ("Security libs", libraries),
            ("AI SDKs", names(overview.get("ai_sdks", []))),
            ("Runtimes", runtimes),
            ("Build and test", names([*overview["package_tools"], *overview["test_tools"]])),
        ),
        "Technology stack",
        concise=True,
    ) + profile_rows(
        style,
        (
            ("Languages", counted(overview["languages"], "language", "files")),
            ("Files", f"{files['read']:,} read, {files['lines']:,} lines"),
            ("Routes", route_summary),
            ("HTTP methods", route_methods),
            ("API types", route_kinds),
            ("Not checked", ", ".join(gaps)),
        ),
        "Code",
        concise=True,
    )


def overview_section(style, overview, *, concise=False):
    """Repository context above the topics; none of it reaches a score."""
    if not overview:
        return []
    development = overview["development"]
    stack = overview.get("stack")

    def names(rows):
        return ", ".join(safe(name) for name in rows)

    runtime_rows = [
        f"{safe(row['runtime'])} {safe(row['version'])} ({location(row)})"
        for row in overview["runtimes"][:6]
    ]
    runtimes = ", ".join(runtime_rows)
    if concise and len(runtimes) > style.width - 20:
        runtimes = [row + ("," if index < len(runtime_rows) - 1 else "")
                    for index, row in enumerate(runtime_rows)]
    ci = ", ".join(
        f"{safe(row['system'])} ({plural(row['files'], 'file')})"
        for row in development["ci"]
    )
    if ci and development["ci_steps"]:
        ci += "; runs " + " and ".join(development["ci_steps"])
    risks = risk_rows(overview["technology_risks"])
    routes = overview.get("routes")
    route_summary, route_methods, route_kinds = "", "", ""
    if routes is not None:
        route_summary = f"{routes['total']} recognized"
        route_methods = ", ".join(
            f"{safe(method)} {count}" for method, count in routes["by_type"].items()
            if method != "WebSocket"
        )
        route_labels = {"HTTP": "HTTP (unclassified)", "REST": "REST (inferred)"}
        route_kinds = ", ".join(
            f"{route_labels.get(kind, safe(kind))} {count}"
            for kind, count in routes.get("by_kind", {}).items()
        )
    lines = ["", style.paint("Overview", "bold")]
    if concise and stack:
        lines += stack_sections(
            style, overview, stack, runtimes, (route_summary, route_methods, route_kinds)
        )
    else:
        lines += profile_rows(
            style,
            (
                ("Languages", counted(overview["languages"], "language", "files")),
                ("Files", f"{overview['files']['read']:,} read, {overview['files']['lines']:,} lines" if concise else file_row(overview["files"])),
                *(
                    (
                        ("Frontend", stack_row(stack["frontend"])),
                        ("Backend", stack_row(stack["backend"])),
                        ("Databases", names(stack["databases"])),
                        ("Security libs", names(stack["security_libraries"])),
                    )
                    if stack else (("Frameworks", names(overview["frameworks"])),)
                ),
                ("Routes", route_summary),
                ("HTTP methods", route_methods),
                ("API types", route_kinds),
                ("AI SDKs", names(overview.get("ai_sdks", []))),
                ("Test tools", names(overview["test_tools"])),
                ("Runtimes", runtimes),
                ("Package tools", names(overview["package_tools"])),
                *(
                    (
                        ("Rules cover", names(stack["languages_with_rules"])),
                        ("No rules for", names(stack["languages_without_rules"])),
                        ("Unread routes", names(stack["routes_not_read"])),
                    )
                    if stack else ()
                ),
            ),
            "Technology",
            concise=concise,
        )
    if risks:
        lines += profile_rows(style, risks, "Technology risks", concise=concise,
                              value_style="yellow")
    elif not concise:
        lines += note(
            style,
            "Technology risks: none recognized from the bundled list; no proof of absence.",
        )
    lines += profile_rows(
        style,
        (
            *(history_rows(development["history"], width=style.width - 20 if concise else None)
              if not concise or "unavailable" not in development["history"] else ()),
            ("Process files", names(development["process_files"])),
            ("CI", ci),
            ("Quality tools", names(development["quality_tools"])),
            ("Security tools", names(development["security_tools"])),
        ),
        "Development",
        concise=concise,
    )
    return lines


def render_repository(result, summary, style=None):
    """A subscore with a few concrete examples directly beneath each topic."""
    style = style or Style()
    scope = result["scope"]
    revision = f" @ {safe(scope['revision'][:12])}" if scope.get("revision") else ""
    partial = result["score"] is None
    band = style.band(result["score"] if not partial else result.get("observed_score"))
    lines = [
        style.paint("Security score", "bold")
        + f" {style.dot} "
        + style.paint(summary, band, "bold"),
        f"Scope: {safe(scope['repository'])}{revision}",
        *note(
            style, "Findings are static pattern matches; exploitability unverified.", ""
        ),
    ]
    if partial:
        lines += note(
            style,
            "Partial result: subscores describe recognized evidence only; no repository grade is available.",
            "",
        )
    if scope.get("check_selection"):
        selection = scope["check_selection"]
        text = f"Checks: {safe(selection['checks'])}"
        if selection.get("skip_checks"):
            text += f"; skipped: {safe(selection['skip_checks'])}"
        lines += note(
            style, text + f" ({selection['count']} selected; subset assessment).", ""
        )
    lines += overview_section(style, result.get("overview"))
    topics = subcategories(result)
    width = max(len(topic["title"]) for topic in topics)
    for topic in topics:
        lines += ["", topic_header(style, topic, width)]
        lines += score_explanation(style, topic)
        lines += topic_examples(style, topic)
        if topic["id"] == "authentication":
            lines += identity_profile(style, result.get("architecture") or {})
        if topic["id"] == "architecture":
            lines += architecture_profile(style, result.get("architecture", {}))
            lines += note(
                style,
                "Basis: selected execution, SQL and deserialization patterns; no full architectural review.",
            )
        if topic["id"] == "dependencies":
            lines += dependency_profile(style, result.get("architecture") or {})
        if topic["id"] == "deployment":
            lines += infrastructure_profile(result.get("architecture") or {})
            lines += compose_profile(style, result.get("architecture") or {})

    count = len(result["findings"])
    lines += [
        "",
        style.paint("Coverage", "bold"),
        f"  {plural(result['coverage'].get('files_checked', 0), 'file')} checked {style.dot} "
        f"{plural(count, 'finding')} {style.dot} "
        f"{COVERAGE_STATUS.get(result['verdict'], result['verdict'])}",
    ]
    exclusions = {}
    for row in result["exclusions"]:
        if row["reason"] not in SCOPE_REASONS:
            exclusions.setdefault((row["reason"], row.get("detail")), []).append(
                row["file"]
            )
    for (reason, detail), paths in sorted(
        exclusions.items(), key=lambda pair: str(pair[0])
    ):
        description = (
            f"{plural(len(paths), 'file')} over the 512 KiB limit"
            if reason == "oversized"
            else f"{len(paths)} {safe(reason)}"
        )
        if detail:
            description += " (" + safe(detail) + ")"
        extra = f" (+{len(paths) - 1} more)" if len(paths) > 1 else ""
        lines += note(style, f"{description}: {safe(paths[0])}{extra}")
    errors = result.get("source_errors", [])
    if errors:
        extra = f" (+{len(errors) - 1} more)" if len(errors) > 1 else ""
        lines += note(
            style,
            f"{plural(len(errors), 'file')} could not be parsed: {safe(errors[0]['file'])}{extra}; "
            "affected checks stay unclear.",
        )
    unsupported = sum(row["rule"] == "SOURCE-COVERAGE" for row in result["checks"])
    unknown = sum(
        has_unknown(row) and row["area"] != "repository-host"
        for row in result["checks"]
    )
    if unknown:
        lines += note(
            style,
            f"{plural(unknown, 'check')} inconclusive; {plural(unsupported, 'unsupported source file')}.",
        )
    for warning in result["warnings"]:
        if not warning.startswith("Coverage is limited to the bundled rule catalog;"):
            lines += note(style, safe(warning))
    lines += ["", *note(style, score_legend(), "")]
    return "\n".join(lines)
