"""Evidence-qualified area subscores; legacy scoring is deliberately separate."""

import ast
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import PurePosixPath
import re

from score_calculation import POLICY, has_unknown
from score_design import inspect as inspect_design
from score_boundaries import inspect as inspect_boundaries, request_flows
from score_reporting import SCOPE_REASONS
from score_style import safe


CONFIG = POLICY["subscore_policy"]
SEVERITIES = ("critical", "high", "medium", "low")
RULES = {r["id"]: r for r in POLICY["rules"]}
# Generic SQL observations that a resolved request-to-database boundary owns.
BOUNDARY_SQL = {"JS-SQL", "PY-SQL", "JVM-SQL", "GO-SQL"}
# Per ecosystem: the enforcement control that qualifies its other controls, and
# the artifact-integrity control.
SUPPLY_CHAIN_CONTROLS = {
    "Node.js": ("node-locked-install", "node-artifact-integrity"),
    "Python": ("python-locked-install", "python-artifact-hashes"),
    "Gradle": ("gradle-locked-resolution", "gradle-artifact-integrity"),
}


def validate_policy():
    if type(CONFIG["version"]) is not int or CONFIG["version"] < 1:
        raise ValueError("Invalid subscore version")
    for name in ("deductions", "caps"):
        if set(CONFIG[name]) != set(SEVERITIES) or any(
            type(v) is not int or not 0 <= v <= 100 for v in CONFIG[name].values()
        ):
            raise ValueError("Invalid subscore values")
    for a, b in zip(SEVERITIES, SEVERITIES[1:]):
        if CONFIG["deductions"][a] < CONFIG["deductions"][b] or CONFIG["caps"][a] > CONFIG["caps"][b]:
            raise ValueError("Subscore severity order is inverted")
    bands = CONFIG["ratings"]
    if ([b[1] for b in bands] != ["Very good", "Good", "OK", "Needs improvement", "Bad", "Very bad"]
        or any(type(b[0]) is not int or not 0 <= b[0] <= 100 for b in bands)
        or any(a[0] <= b[0] for a, b in zip(bands, bands[1:])) or bands[-1][0] != 0):
        raise ValueError("Invalid subscore rating bands")
    if type(CONFIG["minimum_positive_criteria"]) is not int or CONFIG["minimum_positive_criteria"] < 2:
        raise ValueError("Positive ratings need independent control evidence")
    weight = CONFIG["review_weight"]
    if type(weight) not in (int, float) or not 0 < weight <= 1:
        raise ValueError("Review hints must deduct a share of a confirmed finding")
    if [d["id"] for d in CONFIG["domains"]] != ["architecture", "identity", "data", "dependencies", "deployment", "ai"]:
        raise ValueError("Invalid subscore domains")
    if any(type(d.get("optional", False)) is not bool for d in CONFIG["domains"]):
        raise ValueError("A domain's optional flag must be true or false")
    for owner, owned in CONFIG.get("location_owners", {}).items():
        if owner not in RULES or any(rule not in RULES for rule in owned):
            raise ValueError("Location owners must name catalog rules")
    if CONFIG["caps"]["high"] >= bands[2][0] or CONFIG["caps"]["critical"] >= bands[4][0]:
        raise ValueError("Serious weaknesses must limit the verdict")
    if any(min(CONFIG["caps"][s], 100 - CONFIG["deductions"][s]) < bands[4][0] for s in SEVERITIES[1:]):
        raise ValueError("A single non-critical weakness must not give the lowest rating")


def unfavorable():
    """Values below the "OK" band are unfavorable; confirmed ones are conclusive."""
    return CONFIG["ratings"][2][0]


def rating(value):
    return next(label for threshold, label in CONFIG["ratings"] if value >= threshold)


def assignment(rule, area):
    for domain in CONFIG["domains"]:
        for criterion, ids in domain["criteria"].items():
            if rule in ids:
                return domain["id"], criterion
    for domain in CONFIG["domains"]:
        if area in domain["areas"]:
            return domain["id"], CONFIG["families"].get(rule, rule)
    return None, None


class Context:
    """Read only already-selected sources; no import, evaluation or extra file reads."""

    def __init__(self, files, budget, commands=()):
        self.files, self.budget, self.cache = files, budget, {}
        self.commands = set(commands)

    def at(self, finding):
        path = finding["file"]
        if path not in self.cache:
            self.budget.check()
            source = self.files.get(path, {})
            text = source.get("text", "")
            tree = None
            if PurePosixPath(path).suffix == ".py" and not source.get("fragment"):
                try:
                    tree = ast.parse(text)
                except (SyntaxError, ValueError, RecursionError):
                    pass
            calls = defaultdict(list)
            if tree is not None:
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        calls[node.lineno].append(node)
            self.cache[path] = (text.splitlines(), calls, tree)
        lines, calls, _ = self.cache[path]
        line = finding.get("line", 0)
        return (lines[line - 1] if 0 < line <= len(lines) else ""), calls.get(line, [])

    def lines(self, finding):
        self.at(finding)
        return self.cache[finding["file"]][0]

    def function(self, finding):
        """Innermost Python function around the finding, if the file parsed."""
        self.at(finding)
        tree, line = self.cache[finding["file"]][2], finding.get("line", 0)
        found = None
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= line <= (node.end_lineno or node.lineno):
                if found is None or node.lineno > found.lineno:
                    found = node
        return found

    def classify(self, finding):
        rule = finding["rule"]
        if rule in CONFIG["context_only"]:
            return "review", "Context alone does not establish a weakness in the protected flow."
        line, calls = self.at(finding)
        if rule == "JS-CORS" and re.search(r"origin\s*:\s*(['\"])\*\1", line):
            return "review", "Wildcard credentialed CORS is a browser-blocked configuration, not reflected-origin credential access."
        if rule == "JS-COOKIE" and re.search(r"\.cookie\(\s*(['\"])theme\1\s*,\s*(['\"])(?:dark|light)\2", line):
            return "neutral", "Fixed presentation cookie; no session credential is established."
        if rule == "PY-JWT" and any(unverified_peek(call) for call in calls):
            return "review", "Claims decoded without a key, e.g. to choose an issuer; whether they are trusted needs review."
        if rule == "GO-JWT" and re.search(r"\bParseUnverified\s*\(", line):
            return "review", "Claims parsed without verification, e.g. to choose an issuer; whether they are trusted needs review."
        if rule == "PASSWORD-HASH" and prehashes(self.function(finding)):
            return "neutral", "The fast digest is a pre-hash; the same function applies a password KDF."
        if rule in TLS_RULES and opt_in(self.lines(finding), finding.get("line", 0)):
            return "review", "Verification is disabled only behind an explicit opt-in setting; who can enable it needs review."
        if rule not in CONFIG["candidate_rules"]:
            return "scored", "Explicit configuration or recognized control weakness."
        if rule in {"JVM-EXEC", "GO-EXEC"} and (finding["file"], finding.get("line", 0)) in self.commands:
            return "scored", "HTTP request data reaches the command in the same method."
        if rule == "PY-EXEC":
            relevant = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id in {"eval", "exec"}]
            if relevant and all(n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) for n in relevant):
                return "neutral", "Execution receives a fixed literal; no external input is established."
            for call in relevant:
                if call.args and any(
                    isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "input"
                    for n in ast.walk(call.args[0])
                ):
                    return "scored", "Interactive input reaches dynamic execution in the same expression."
        return "review", "Input trust, effective controls or execution context needs verification."


TLS_RULES = {"PY-TLS", "PY-TLS-CONTEXT", "JS-TLS", "GO-TLS", "JVM-TLS"}
KDF_NAME = re.compile(r"(?i)pbkdf2|bcrypt|scrypt|argon2")
# Setting names that make insecure transport an explicit choice, e.g. ignoreTLSErrors.
OPT_IN = re.compile(
    r"(?i)insecure|unsafe|ignore\w*(?:tls|ssl|cert)|skip\w*verif|no\w*verif"
    r"|disable\w*(?:tls|ssl|cert|verif)|(?:tls|ssl|cert)\w*(?:skip|ignore)"
)

FUNCTION_START = re.compile(r"(?:def|async\s+def|func|function|class)\b")
METHOD_HEADER = re.compile(r"\)\s*(?:throws\s+[\w.,\s]+)?\{\s*$")  # e.g. Java/Kotlin/JS methods
CONTROL = re.compile(r"(?:if|for|while|switch|catch|try|\})\b")


def unverified_peek(call):
    """jwt.decode(token, options={"verify_signature": False}) without a key only
    reads claims; a key with disabled verification, or an allowed "none"
    algorithm, stays a confirmed weakness."""
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    keywords = {kw.arg: kw.value for kw in call.keywords}
    if name != "decode" or len(call.args) > 1 or None in keywords or keywords.keys() & {"key", "algorithms"}:
        return False
    disabled = lambda value: isinstance(value, ast.Constant) and value.value is False
    options = keywords.get("options")
    return disabled(keywords.get("verify")) or isinstance(options, ast.Dict) and any(
        isinstance(key, ast.Constant) and key.value == "verify_signature" and disabled(value)
        for key, value in zip(options.keys, options.values)
    )


def prehashes(function):
    """A password KDF called in the same function consumes the fast digest."""
    if function is None:
        return False
    for node in ast.walk(function):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if KDF_NAME.search(name or ""):
                return True
    return False


def opt_in(lines, number, levels=3):
    """The finding sits in an `if` block whose condition names an insecure option.

    Brace languages use the enclosing `{` blocks, Python its indentation; up to
    `levels` enclosing blocks are inspected, stopping at a function.
    """
    if not 0 < number <= len(lines):
        return False
    current = lines[number - 1]
    indent = len(current) - len(current.lstrip())
    depth = 0
    for index in range(number - 2, max(-1, number - 80), -1):
        line = lines[index]
        stripped = line.strip()
        if not stripped:
            continue
        python = stripped.endswith(":") and "{" not in stripped
        if python:
            own = len(line) - len(line.lstrip())
            if own >= indent:
                continue
            indent = own
            opener = True
        else:
            depth += line.count("}") - line.count("{")
            opener = depth < 0
            if opener:
                depth = 0
        if not opener:
            continue
        if re.match(r"(?:if|elif|else\s+if)\b|\}\s*else\s+if\b", stripped):
            return bool(OPT_IN.search(stripped))
        if FUNCTION_START.match(stripped) or (
            METHOD_HEADER.search(stripped) and not CONTROL.match(stripped)
        ):
            return False  # opt-in settings are looked for inside one function
        levels -= 1
        if not levels:
            return False
    return False


def deductions(issues):
    """Same criterion: full deduction, then 1/2, 1/4, ...; bounded at twice the
    first, so repetition of one pattern in a large repository cannot alone
    exhaust an area; different criteria still add up.

    Review hints deduct the configured share of their severity and impose no
    severity cap: they indicate, but do not establish, a weakness.
    """
    groups = defaultdict(list)
    for issue in issues:
        groups[issue["criterion"]].append(issue)
    total, cap, rows = Fraction(0), 100, []
    weight = Fraction(str(CONFIG["review_weight"]))
    for criterion, entries in sorted(groups.items()):
        entries.sort(key=lambda r: (bool(r.get("review")), SEVERITIES.index(r["severity"]), r["file"], str(r.get("pointer", r.get("line", 0)))))
        for index, entry in enumerate(entries, 1):
            points = Fraction(CONFIG["deductions"][entry["severity"]])
            if entry.get("review"):
                points *= weight
            else:
                cap = min(cap, CONFIG["caps"][entry["severity"]])
            divisor = 2 ** (index - 1)
            total += points / divisor
            shown = int(points) if points.denominator == 1 else round(float(points), 3)
            rows.append({**entry, "points": shown, "divisor": divisor, "deduction": round(float(points / divisor), 3)})
    # Round once, half upwards, using exact rational arithmetic.
    value = max(Fraction(0), 100 - total)
    rounded = (2 * value.numerator + value.denominator) // (2 * value.denominator)
    return min(rounded, cap), rows, cap, rounded


def assess(result, files, budget):
    validate_policy()
    issues, observed, gaps, hints = defaultdict(dict), defaultdict(set), defaultdict(set), []
    reviews = defaultdict(dict)
    subset = bool(result["scope"].get("check_selection"))
    design = [] if subset else inspect_design(files, budget)
    boundaries, commands = ([], set()) if subset else request_flows(files, budget)
    boundaries = ([] if subset else inspect_boundaries(files, budget)) + boundaries
    context = Context(files, budget, commands)
    boundary_locations = {(row["file"], row["line"]): row for row in boundaries if row["status"] != "unclear"}
    result["coverage"]["design_checks"] = [] if subset else ["DESIGN-CONTAINER-ISOLATION", "DESIGN-DATA-BOUNDARY"]
    design_paths = {r["file"] for r in design}
    # A specific finding owns generic observations at its exact location, e.g.
    # model output reaching eval() owns the unresolved JS-EVAL candidate there.
    owners, related = {}, defaultdict(list)
    for owner, owned in CONFIG.get("location_owners", {}).items():
        for finding in result["findings"]:
            if finding["rule"] == owner:
                for rule in owned:
                    owners[(rule, finding["file"], finding.get("line", 0))] = owner
    for finding in result["findings"]:
        budget.check()
        domain, criterion = assignment(finding["rule"], finding["area"])
        if domain is None:
            continue
        owner = owners.get((finding["rule"], finding["file"], finding.get("line", 0)))
        if owner:
            related[(owner, finding["file"], finding.get("line", 0))].append(finding["rule"])
            continue
        if finding["rule"] == "IAC-PRIVILEGED" and finding["file"] in design_paths:
            continue  # The structured design check owns this component evidence.
        if finding["rule"] in BOUNDARY_SQL and (finding["file"], finding["line"]) in boundary_locations:
            boundary_locations[(finding["file"], finding["line"])].setdefault("related_rules", []).append(finding["rule"])
            continue  # The resolved boundary owns this operation; do not deduct twice.
        disposition, reason = context.classify(finding)
        row = {k: finding[k] for k in ("rule", "file", "line", "severity", "title") if k in finding}
        row.update(criterion=criterion, reason=reason)
        if disposition != "scored":
            hints.append({**row, "domain": domain, "disposition": disposition})
            if disposition == "review":
                gaps[domain].add(f"{criterion}: context requires review")
                key = (criterion, row["file"], row.get("line", 0))
                current = reviews[domain].get(key)
                if current is None:
                    reviews[domain][key] = {**row, "rules": [row["rule"]], "review": True}
                else:
                    current["rules"].append(row["rule"])
                    if SEVERITIES.index(row["severity"]) < SEVERITIES.index(current["severity"]):
                        current["severity"] = row["severity"]
            continue
        key = (criterion, row["file"], row.get("line", 0))
        if key in issues[domain]:
            current = issues[domain][key]
            current["rules"].append(row["rule"])
            if SEVERITIES.index(row["severity"]) < SEVERITIES.index(current["severity"]):
                current["severity"] = row["severity"]
        else:
            issues[domain][key] = {**row, "rules": [row["rule"]]}
    # Specific password-storage evidence owns a hash observation across domains.
    # Keep both detector IDs, but deduct for the shared operation only once.
    shared = {}
    for domain, entries in issues.items():
        for key, row in entries.items():
            if key not in shared:
                shared[key] = (domain, row)
                continue
            old_domain, old = shared[key]
            preferred = CONFIG.get("owners", {}).get(row["criterion"])
            owner = (domain, row) if preferred in row["rules"] else (old_domain, old)
            merged = {**owner[1], "rules": sorted(set(old["rules"] + row["rules"]))}
            merged["severity"] = min((old["severity"], row["severity"]), key=SEVERITIES.index)
            shared[key] = (owner[0], merged)
    issues = defaultdict(dict)
    for key, (domain, row) in shared.items():
        issues[domain][key] = row
    for (owner, path, line), rules in related.items():
        domain, criterion = assignment(owner, RULES[owner]["area"])
        row = issues[domain].get((criterion, path, line))
        if row:
            row["rules"] += [rule for rule in sorted(set(rules)) if rule not in row["rules"]]
    for check in result["checks"]:
        if check["rule"] in BOUNDARY_SQL and check.get("locations"):
            remaining = [item for item in check["locations"] if (check["file"], item["line"]) not in boundary_locations]
            if not remaining:
                continue
            check = {**check, "locations": remaining}
            check["status"] = "unclear" if any(item["status"] == "unclear" for item in remaining) else "violated" if any(item["status"] == "violated" for item in remaining) else "satisfied"
        domain, criterion = assignment(check["rule"], check["area"])
        if domain is None:
            continue
        if has_unknown(check):
            gaps[domain].add(f"{criterion}: unresolved check")
        # Technology/presence-only evidence cannot qualify a positive score.
        if check["status"] == "satisfied" and not has_unknown(check) and not RULES.get(check["rule"], {}).get("positive_only") and criterion not in CONFIG["workflow_criteria"]:
            observed[domain].add(criterion)
    for row in design:
        if row["status"] == "violated":
            key = ("isolation", row["file"], row["pointer"])
            issues["architecture"][key] = {
                **row, "rules": [row["rule"]], "title": "Declared container breaks the host isolation boundary",
            }
        elif row["status"] == "satisfied":
            observed["architecture"].update(row.get("supported_criteria", [row["criterion"]]))
        else:
            gaps["architecture"].add("isolation: unresolved container design")
    for row in boundaries:
        if row["status"] == "violated":
            key = (row["criterion"], row["file"], row["line"])
            issues["architecture"][key] = {
                **row, "rules": [row["rule"], *row.get("related_rules", [])], "title": row["reason"],
            }
        elif row["status"] == "satisfied":
            observed["architecture"].add(row["criterion"])
        else:
            gaps["architecture"].add("query-binding: request-to-database flow requires review")
    for domain in CONFIG["domains"]:
        for criterion in domain["required"]:
            gaps[domain["id"]].add(f"{criterion}: requires design or access-flow review")
    if not subset:
        for profile in result.get("architecture", {}).get("supply_chain", []):
            controls = {row["criterion"]: row for row in profile["controls"]}
            if profile["ecosystem"] == "Node.js":
                unresolved = {c["file"] for c in result["checks"] if c["rule"] == "NPM-SOURCES" and has_unknown(c)}
                resolved = set(profile["resolved_registry_manifests"])
                if unresolved and unresolved <= resolved:
                    gaps["dependencies"].discard("NPM-SOURCES: unresolved check")
                    result["coverage"]["resolved_check_gaps"] = [{
                        "rule": "NPM-SOURCES", "files": sorted(unresolved),
                        "basis": "Matching manifest constraints and located registry artifacts with integrity in the npm lockfile.",
                    }]
            install, integrity = SUPPLY_CHAIN_CONTROLS[profile["ecosystem"]]
            enforced = controls[install]["status"] == "supported"
            if not enforced:
                gaps["dependencies"].add(f"{profile['ecosystem']}: locked installation enforcement is not established")
            if controls[integrity]["status"] != "supported":
                gaps["dependencies"].add(f"{profile['ecosystem']}: artifact integrity is not established")
            for criterion, row in controls.items():
                if row["status"] == "supported" and enforced:
                    observed["dependencies"].add(criterion)
                if criterion == "node-lock-consistency" and row["status"] == "weakness":
                    for location in row["locations"]:
                        if location.get("matches") is not False:
                            continue
                        key = (criterion, location["file"], location["line"])
                        issues["dependencies"][key] = {
                            **location, "criterion": criterion, "severity": "medium",
                            "rule": "SC-NODE-LOCK-CONSISTENCY", "rules": ["SC-NODE-LOCK-CONSISTENCY"],
                            "title": "Manifest constraints differ from the npm lockfile workspace entry",
                            "reason": "The captured manifest and lockfile disagree.",
                        }
    incomplete = result["verdict"] == "incomplete"
    global_unknown = any(c["area"] == "coverage" and has_unknown(c) for c in result["checks"])
    subscores = []
    for domain in CONFIG["domains"]:
        name = domain["id"]
        # An optional area applies only where its subject is recognized; partial
        # processing or check selection cannot establish its absence.
        if domain.get("optional") and not (
            issues[name] or incomplete or subset or global_unknown
            or any(c["area"] in domain["areas"] and c["status"] != "not_applicable" for c in result["checks"])
        ):
            subscores.append({
                "id": name, "title": domain["title"], "applicable": False, "score": None,
                "rating": "Not applicable", "reason": "No AI integration or agent configuration was recognized.",
                "coverage": "not applicable", "controls": [], "gaps": [], "breakdown": [],
                "severity_cap": 100, "confirmed_score": None, "score_before_cap": None,
                "independent_weaknesses": 0,
                "limitations": list(domain.get("limitations", [])),
            })
            continue
        if incomplete:
            gaps[name].add("Required source processing did not complete")
        if subset:
            gaps[name].add("Only a subset of checks was selected")
        if global_unknown and name in {"architecture", "identity", "data"}:
            gaps[name].add("Application source coverage is unresolved")
        entries = list(issues[name].values())
        # A confirmed finding at the same criterion and location owns a review hint.
        unconfirmed = [row for key, row in sorted(reviews[name].items(), key=lambda p: str(p[0])) if key not in issues[name]]
        value, breakdown, cap, before_cap = deductions(entries + unconfirmed)
        confirmed_value = deductions(entries)[0] if unconfirmed else value
        positive_basis = len(observed[name]) >= CONFIG["minimum_positive_criteria"] and not gaps[name]
        # Any evidence gives an indicative value; with gaps it is labelled partial.
        assessable = bool(entries or unconfirmed or observed[name])
        if not positive_basis:
            gaps[name].add("Insufficient independent control evidence for a positive assessment")
        order = lambda e: (SEVERITIES.index(e["severity"]), e["file"], str(e.get("pointer", e.get("line", 0))))
        if positive_basis and not entries:
            reason = "Recognized controls satisfy the assessed static criteria."
        elif entries:
            reason = min(entries, key=order)["title"]
        elif unconfirmed:
            reason = f"{min(unconfirmed, key=order)['title']} (review hint)"
        elif observed[name]:
            reason = "Recognized controls found; the evidence is incomplete."
        else:
            reason = "Insufficient evidence to assess this area."
        subscores.append({
            "id": name, "title": domain["title"], "applicable": True, "score": value if assessable else None,
            "rating": rating(value) if assessable else "Not assessed", "reason": reason,
            "coverage": "limited" if gaps[name] else "assessed static criteria",
            "confirmed_score": confirmed_value if entries else None,
            "score_before_cap": before_cap if assessable else None,
            "partial": assessable and bool(gaps[name]) and (
                confirmed_value >= unfavorable() or rating(confirmed_value) != rating(value)
            ),
            "controls": sorted(observed[name]), "gaps": sorted(gaps[name]),
            "breakdown": breakdown, "severity_cap": cap, "independent_weaknesses": len(entries),
            "limitations": list(domain.get("limitations", [])),
        })
    complete_basis = all(s["score"] is not None and not s["gaps"] for s in subscores if s["applicable"])
    assessed = [s for s in subscores if s["score"] is not None]
    if assessed:
        worst = min(assessed, key=lambda s: (s["score"], s["partial"]))
        overall = {"rating": worst["rating"], "reason": f"{worst['title']}: {worst['reason']}"}
        # Positive controls can establish a basis without any deductions. Areas
        # with review hints alone have no score independent of those hints.
        basis = min((s["confirmed_score"] if s["confirmed_score"] is not None else 100
                     for s in assessed if s["confirmed_score"] is not None or s["controls"]), default=None)
        overall["score_without_review_hints"] = basis
        if not complete_basis and (basis is None or basis >= unfavorable() or rating(basis) != worst["rating"]):
            overall["partial"] = True
            overall["reason"] = f"{overall['reason'].rstrip('.')} ({'; '.join(partial_causes(subscores))})."
    else:
        overall = {"rating": "Not assessed", "score_without_review_hints": None,
                   "reason": "No area has evidence for an assessment."}
    # Explicitly remove every legacy scalar/group index from this output contract.
    for key in ("score", "grade", "observed_score", "areas", "origin_groups"):
        result.pop(key, None)
    result.update(analysis="security-assessment", scoring_version=CONFIG["version"],
                  scoring_policy="area-subscores", subscores=subscores, overall=overall,
                  review_hints=hints, design_evidence=design)
    result["boundary_evidence"] = boundaries
    result["comparability"].update(scoring_version=CONFIG["version"], scoring_policy="area-subscores")
    result["verdict"] = "incomplete" if incomplete else "assessed" if complete_basis else "limited"
    return result


# What can rate an area, in the words of the console report.
RATED_FROM = {
    "architecture": "a request value followed into a database query within one handler, or explicit container isolation",
    "identity": "token validation, password storage, cookie, CORS or CSRF settings, or access rules",
    "data": "database queries, code or command execution, deserialization, output encoding, cryptography or secrets",
    "dependencies": "pinned images or CI actions, package sources, enforced lockfiles or CI steps",
    "deployment": "TLS verification, debug or diagnostic settings, or public Terraform resources",
    "ai": "handling of model output, model conversations, MCP servers or agent permissions",
}


def unrated_reasons(row, result):
    """Why an applicable area has no number: what would rate it and what was in the way."""
    from score_reporting import plural

    gaps = row["gaps"]
    if any(gap.startswith("Only a subset") for gap in gaps):
        return ["Only a subset of checks was selected; none of them rates this area."]
    unread = any(check["area"] == "coverage" and has_unknown(check) for check in result["checks"])
    if row["id"] == "ai" and not any(
        check["area"] == "ai" and check["status"] != "not_applicable" for check in result["checks"]
    ):
        return ["No AI use was recognized, but part of the application source could not be checked."
                if unread else "Not enough evidence to tell whether AI is used."]
    lines = [f"Needs at least one of: {RATED_FROM[row['id']]}. None could be rated."]
    unresolved = sorted({
        name.replace("-", " ") if name.islower() else name
        for gap in gaps for name in [gap.partition(":")[0]]
        if gap.endswith((": unresolved check", "request-to-database flow requires review", "unresolved container design"))
    })
    if unresolved:
        lines.append(f"Found, but unclear without manual review: {', '.join(map(safe, unresolved))}.")
    if row["id"] == "architecture" and "query binding" not in unresolved:
        calls = result.get("architecture", {}).get("sql_queries", {}).get("calls", 0)
        if calls:
            lines.append(f"{plural(calls, 'query call')} recognized, but not rated here: "
                         "no request value was followed into a query.")
    if row["id"] == "identity":
        lines.append("Access to individual resources always needs manual review.")
    if unread and row["id"] in {"architecture", "identity", "data"}:
        lines.append("Part of the application source could not be checked.")
    return lines


def partial_causes(subscores):
    """Why an overall value is only indicative, most decisive cause first."""
    applicable = [s for s in subscores if s["applicable"]]
    rated = [s for s in applicable if s["score"] is not None]
    gaps = [gap for s in rated for gap in s["gaps"]]
    review = "requires design or access-flow review"
    causes = []
    if len(rated) < len(applicable):
        causes.append(f"{len(rated)} of {len(applicable)} areas rated")
    if any(review in gap for gap in gaps):
        causes.append("access to individual resources needs manual review")
    if any(row.get("review") for s in rated for row in s["breakdown"]):
        causes.append("review hints are unconfirmed")
    if any(review not in gap and not gap.endswith("context requires review") for gap in gaps):
        causes.append("some evidence is incomplete")
    return causes


def assessment_summary(result, style):
    applicable = [s for s in result["subscores"] if s["applicable"]]
    rated = [s for s in applicable if s["score"] is not None]
    if not rated:
        return style.paint("Not assessed", "bold")
    with_hints = min(s["score"] for s in rated)
    basis = result["overall"]["score_without_review_hints"]
    if basis is None:
        parts = [f"Review hints only: {with_hints}/100"]
    else:
        parts = [style.paint(f"{basis}/100 ({rating(basis)})", style.band(basis), "bold")]
        if with_hints != basis:
            parts.append(f"with review hints {with_hints}/100")
    if (basis is None or basis >= unfavorable()) and any(s["gaps"] for s in applicable):
        if len(rated) < len(applicable):
            parts.append(f"{len(rated)} of {len(applicable)} areas rated")
        else:
            complete = sum(not s["gaps"] for s in rated)
            parts.append(f"{complete} of {len(applicable)} areas fully assessed")
    return f" {style.dot} ".join(parts)


def render(result, details=False, style=None):
    from score_reporting import (
        ai_profile, architecture_profile, dependency_profile, entry, identity_profile,
        infrastructure_profile, note, overview_section, plural, source_priority,
        supply_chain_profile, compose_profile, wrapped,
    )
    from score_style import BAR_WIDTH, Style

    style = style or Style()
    summary = assessment_summary(result, style)
    if not details:
        return summary

    lines = [style.paint("Security score", "bold") + f" {style.dot} " + summary]
    scope = result["scope"]
    revision = f" @ {safe(scope['revision'][:12])}" if scope.get("revision") else ""
    lines.append(f"Scope: {safe(scope['repository'])}{revision}")
    if result["verdict"] == "incomplete":
        lines += [style.paint(line, "yellow") for line in wrapped(
            "Assessment incomplete; some files or checks could not be processed.",
            style.width, "",
        )]
    lines += overview_section(style, result.get("overview"), concise=True)
    lines += ["", *note(
        style,
        "Scoring: lowest assessed area when assessable; deductions accumulate; minimum score 0.",
        "",
    )]
    width = max(len(row["title"]) for row in result["subscores"])
    architecture = result.get("architecture", {})
    for row in result["subscores"]:
        if row["score"] is None:
            points = "—" if style.unicode else "-"
            bar = " " * (BAR_WIDTH if style.unicode else BAR_WIDTH + 2)
        else:
            points = f"{row['score']}/100"
            bar = style.bar(row["score"])
        lines += ["", (
            style.paint(f"{row['title']:<{width}}", "bold") + "  "
            + style.paint(f"{points:>7}", style.band(row["score"]), "bold")
            + f"  {bar}  "
            + style.paint(row["rating"] + (", partial" if row.get("partial") else ""), style.band(row["score"]))
        )]
        before_cap = row.get("score_before_cap")
        if before_cap is not None and before_cap > row["severity_cap"]:
            lines += note(style, f"After deductions: {before_cap}/100. Severity cap: {row['severity_cap']}/100.")
        confirmed = row.get("confirmed_score")
        if confirmed is not None and confirmed != row["score"]:
            lines += note(style, f"Scored findings alone: {confirmed}/100 ({rating(confirmed)}). "
                          f"Including review hints: {row['score']}/100.")
        groups = defaultdict(list)
        for item in row["breakdown"]:
            groups[(tuple(item["rules"]), bool(item.get("review")))].append(item)
        ranked = sorted(groups.items(), key=lambda pair: (
            min(SEVERITIES.index(item["severity"]) for item in pair[1]),
            -sum(item["deduction"] for item in pair[1]), pair[0],
        ))
        for (rules, review), items in ranked[:3]:
            first = min(items, key=lambda item: (source_priority(item["file"]), str(item.get("pointer", item.get("line", 0)))))
            severity = min((item["severity"] for item in items), key=SEVERITIES.index)
            deduction = sum(item["deduction"] for item in items)
            location = f"{safe(first['file'])}:{safe(first.get('pointer', first.get('line', '?')))}"
            more = f" (+{len(items) - 1} more)" if len(items) > 1 else ""
            title = first["reason"] if "DESIGN-CONTAINER-ISOLATION" in rules else first["title"]
            lines += entry(style, style.tag(severity), safe(title),
                           f"{', '.join(rules)} {style.dot} {location}{more}",
                           suffix=f" (-{deduction:.1f} points{', review hint' if review else ''})")
        if len(ranked) > 3:
            hidden = sum(item["deduction"] for _, items in ranked[3:] for item in items)
            lines += note(style, f"+{len(ranked) - 3} more finding types (-{hidden:.1f} points).")
        if not row["applicable"]:
            lines += note(style, row["reason"])
        elif row["score"] is None:
            for reason in unrated_reasons(row, result):
                lines += note(style, reason)
        if row["id"] == "ai":
            lines += ai_profile(style, result["checks"], concise=True)
        elif row["id"] == "identity":
            lines += identity_profile(style, architecture, concise=True)
        elif row["id"] == "architecture":
            if row["score"] is not None:
                lines += note(style, "Score scope: supported static data-access, isolation and privilege checks.")
            lines += architecture_profile(style, architecture, concise=True)
            design = {}
            for item in result.get("design_evidence", []):
                if item["status"] != "violated":
                    design.setdefault((item["status"], item["reason"]), []).append(item)
            for (status, reason), items in list(design.items())[:2]:
                first = items[0]
                tag = style.paint(f"{'OK' if status == 'satisfied' else 'REVIEW':<8}", "green" if status == "satisfied" else "yellow")
                location = f"{safe(first['file'])}:{safe(first['pointer'])}"
                more = f" (+{len(items) - 1} more)" if len(items) > 1 else ""
                lines += entry(style, tag, safe(reason), location + more)
            boundaries = result.get("boundary_evidence", [])
            handlers = {(item["file"], item["source"]["offset"]) for item in boundaries
                        if item["status"] == "violated" and "offset" in item["source"]}
            if handlers:
                lines += note(style, f"Request data embedded in SQL in {plural(len(handlers), 'recognized handler')}.")
            protected = [item for item in boundaries if item["status"] == "satisfied"]
            for item in protected[:2]:
                lines += entry(style, style.paint(f"{'OK':<8}", "green"), safe(item["reason"]),
                               f"{safe(item['file'])}:{item['line']}")
        elif row["id"] == "dependencies":
            lines += dependency_profile(style, architecture, concise=True)
            lines += supply_chain_profile(style, architecture)
            repository_gaps = architecture.get("artifact_repository_gaps", [])
            if repository_gaps:
                paths = ", ".join(safe(gap["file"]) for gap in repository_gaps[:2])
                more = f", +{len(repository_gaps) - 2} more" if len(repository_gaps) > 2 else ""
                lines += note(style, f"Package repository settings were not inspected ({paths}{more}).")
        elif row["id"] == "deployment":
            for line in infrastructure_profile(architecture, limit=3):
                lines += note(style, line)
            lines += compose_profile(style, architecture)

    lines += ["", style.paint("Coverage", "bold")]
    count = sum(row["independent_weaknesses"] for row in result["subscores"])
    weaknesses = plural(count, "finding")
    lines += note(style, f"{plural(result['coverage'].get('files_checked', 0), 'file')} checked {style.dot} "
                  f"{weaknesses}")
    hints = [hint for hint in result["review_hints"] if hint["disposition"] == "review"]
    if hints:
        lines += note(style, f"{len(hints)} further observations need manual review.")
    errors = result.get("source_errors", [])
    if errors:
        more = f", +{len(errors) - 1} more" if len(errors) > 1 else ""
        lines += note(style, f"{plural(len(errors), 'file')} could not be parsed ({safe(errors[0]['file'])}{more}).")
    exclusions = [row for row in result.get("exclusions", []) if row["reason"] not in SCOPE_REASONS]
    if exclusions:
        more = f", +{len(exclusions) - 1} more" if len(exclusions) > 1 else ""
        lines += note(style, f"{plural(len(exclusions), 'source item')} excluded ({safe(exclusions[0]['file'])}{more}).")
    from score_overview import LANGUAGES  # only a --details render loads the overview

    unsupported = Counter(
        LANGUAGES.get(PurePosixPath(row["file"]).suffix.lower(), PurePosixPath(row["file"]).suffix.lower())
        for row in result["checks"] if row["rule"] == "SOURCE-COVERAGE"
    )
    if unsupported:
        languages = ", ".join(f"{safe(name)} {count}" for name, count in sorted(unsupported.items(), key=lambda p: (-p[1], p[0])))
        total = sum(unsupported.values())
        lines += note(style, f"{plural(total, 'source file')} in languages without rules {'was' if total == 1 else 'were'} "
                             f"not analyzed ({languages}); Architecture, Identity and Data stay limited.")
    if result["overall"].get("partial"):
        causes = "; ".join(partial_causes(result["subscores"]))
        lines += note(style, f"Partial overall score, indicative only: {causes}.")
    if any(row["coverage"] == "limited" for row in result["subscores"]):
        lines += note(style, "Some areas lack sufficient evidence; runtime protection remains unverified.")
    lines += note(style, "All findings, calculations and check results: --json or --yaml.")
    return "\n".join(lines)
