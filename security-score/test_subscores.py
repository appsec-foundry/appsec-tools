"""REQ-03/04/07: observable ranking, evidence boundaries and CLI compatibility."""

import contextlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent / "scripts"))
import score
import score_sources
import score_assessment as assessment
import score_design
import score_profiles
from score_sources import Budget
from score_style import Style

# A source file above the per-file read limit: excluded from the scan.
OVERSIZED = "x = 1\n" * 100000


def failed_scan():
    """A scan that stops with a source error after the file checks: processing incomplete."""
    return patch.object(score, "describe", side_effect=score.SourceError("Time budget exhausted."))


class Invocation:
    def invoke(self, files, *flags):
        with tempfile.TemporaryDirectory(prefix="subscore-test-") as directory:
            for path, source in files.items():
                target = Path(directory, path)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = score.main([directory, "--json", *flags])
            return status, json.loads(out.getvalue())

    def area(self, result, name):
        return next(row for row in result["subscores"] if row["id"] == name)


class SubscoreTests(Invocation, unittest.TestCase):
    def test_route_summary_is_details_only_and_does_not_change_assessment(self):
        files = {"app.py": "@app.get('/items')\ndef items(): pass\n"}
        plain_status, plain = self.invoke(files)
        detail_status, detailed = self.invoke(files, "--details")
        self.assertEqual(plain_status, detail_status)
        self.assertNotIn("overview", plain)
        self.assertEqual(detailed["overview"]["routes"], {
            "total": 1, "by_type": {"GET": 1}, "by_kind": {"HTTP": 1},
        })
        for key in ("overall", "subscores", "findings", "checks"):
            self.assertEqual(plain[key], detailed[key])
        rendered = " ".join(score.render(detailed, details=True).split())
        self.assertIn("Routes 1 recognized", rendered)
        self.assertIn("HTTP methods GET 1", rendered)
        self.assertIn("API types HTTP (unclassified) 1", rendered)
        self.assertNotIn("Routes", score.render(detailed))

    def test_route_api_types_are_readable_and_preserve_security_results(self):
        files = {"app.ts": """
import { createHandler } from 'graphql-http/lib/use/express';
app.use('/private-query', createHandler({schema}));
app.get('/private-items', handler);
app.get('/api/items', handler);
app.websocket('/private-events', handler);
"""}
        plain_status, plain = self.invoke(files)
        detail_status, detailed = self.invoke(files, "--details")
        self.assertEqual(plain_status, detail_status)
        for key in ("overall", "subscores", "findings", "checks"):
            self.assertEqual(plain[key], detailed[key])
        self.assertEqual(detailed["overview"]["routes"], {
            "total": 4, "by_type": {"ALL": 1, "GET": 2, "WebSocket": 1},
            "by_kind": {"GraphQL": 1, "HTTP": 1, "REST": 1, "WebSocket": 1},
        })
        _, legacy = self.invoke(files, "--details", "--legacy-score")
        for result in (detailed, legacy):
            rendered = score.render(result, details=True)
            self.assertRegex(rendered, r"(?m)^ +Routes +4 recognized$")
            self.assertRegex(rendered, r"(?m)^ +HTTP methods +ALL 1, GET 2$")
            self.assertRegex(rendered, r"(?m)^ +API types +GraphQL 1, HTTP \(unclassified\) 1, REST \(inferred\) 1, WebSocket 1$")
        serialized = json.dumps(detailed["overview"])
        self.assertNotIn("/private-", serialized)
        self.assertNotIn("/api/items", serialized)
        self.assertNotIn("createHandler", serialized)

    def test_score_alias_matches_default_in_text_json_and_yaml(self):
        with tempfile.TemporaryDirectory(prefix="default-score-test-") as directory:
            Path(directory, "app.py").write_text("requests.get(url, verify=False)\n")
            for flags in ([], ["--json"], ["--yaml"]):
                results = []
                for alias in ([], ["--score"]):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        status = score.main([directory, *flags, *alias])
                    results.append((status, out.getvalue(), err.getvalue()))
                self.assertEqual(results[0], results[1])
                self.assertEqual(results[0][0], 2)
                if flags == ["--json"]:
                    self.assertEqual(json.loads(results[0][1])["analysis"], "security-assessment")
                elif flags == ["--yaml"]:
                    self.assertFalse(results[0][1].startswith("security-score "))
                    self.assertIn('"security-assessment"', results[0][1])

    def test_default_quiet_output_keeps_legacy_number(self):
        with tempfile.TemporaryDirectory(prefix="default-quiet-test-") as directory:
            Path(directory, "app.py").write_text("eval(payload)\n")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = score.main([directory, "--quiet"])
            self.assertEqual(status, 0)
            self.assertEqual(out.getvalue(), "59\n")
            self.assertEqual(err.getvalue(), "")

    def test_compact_failure_keeps_one_stdout_line_and_incomplete_exit_status(self):
        with tempfile.TemporaryDirectory(prefix="compact-failure-test-") as directory:
            Path(directory, "app.py").write_text("requests.get(url, verify=False)\n")
            for flags in ([], ["--score"], ["--details"]):
                out, err = io.StringIO(), io.StringIO()
                with failed_scan(), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    status = score.main([directory, *flags])
                self.assertEqual(status, 1)
                if flags == ["--details"]:
                    self.assertIn("Assessment incomplete", out.getvalue())
                    self.assertEqual(out.getvalue().count("Duration:"), 1)
                else:
                    self.assertEqual(out.getvalue(), "69/100 (Needs improvement)\n")
                    self.assertNotIn("Processing incomplete", err.getvalue())

    def test_one_safe_pattern_gives_only_a_partial_indication(self):
        status, result = self.invoke({"app.py": "import ast\nast.literal_eval(value)\n"})
        self.assertEqual(status, 2)
        self.assertEqual(len(result["subscores"]), 6)
        data = self.area(result, "data")
        self.assertEqual((data["score"], data["partial"]), (100, True))
        self.assertTrue(all(row["score"] is None for row in result["subscores"] if row["id"] != "data"))
        self.assertEqual((result["overall"]["rating"], result["overall"]["partial"]), ("Very good", True))
        self.assertFalse({"score", "observed_score", "grade", "areas", "origin_groups"} & result.keys())

    def test_confirmed_disable_retains_unfavorable_rating_despite_missing_context(self):
        status, result = self.invoke({"app.py": "import requests\nrequests.get(url, verify=False)\n"})
        area = self.area(result, "deployment")
        self.assertEqual((area["score"], area["rating"]), (69, "Needs improvement"))
        self.assertEqual(result["overall"]["rating"], "Needs improvement")
        self.assertEqual(status, 2)
        self.assertEqual(area["coverage"], "limited")

    def test_overlapping_tls_rules_deduct_once(self):
        _, result = self.invoke({"app.py": "import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\n"})
        area = self.area(result, "deployment")
        self.assertEqual(area["score"], 69)
        self.assertEqual(area["independent_weaknesses"], 1)
        self.assertEqual(set(area["breakdown"][0]["rules"]), {"PY-TLS", "PY-TLS-CONTEXT"})

    def test_password_hash_overlap_has_one_owner_across_domains(self):
        _, result = self.invoke({"app.py": "import hashlib\nast.literal_eval(value)\ncursor.execute('SELECT 1')\nhashed = hashlib.md5(password.encode()).hexdigest()\n"})
        self.assertEqual(self.area(result, "identity")["score"], 69)
        self.assertEqual(self.area(result, "data")["score"], 100)
        self.assertEqual(sum(len(row["breakdown"]) for row in result["subscores"]), 1)
        self.assertEqual(set(self.area(result, "identity")["breakdown"][0]["rules"]), {"PASSWORD-HASH", "PY-HASH"})

    def test_selected_checks_do_not_expand_into_design_inspection(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "spec": {"containers": [{"securityContext": {"privileged": True}}]}}
        _, result = self.invoke({"pod.json": json.dumps(pod)}, "--checks", "PY-EXEC")
        self.assertIsNone(self.area(result, "architecture")["score"])
        self.assertEqual(result["coverage"]["design_checks"], [])

    def test_repeated_independent_weaknesses_continue_to_matter(self):
        values = []
        for count in (1, 2, 3, 4):
            _, result = self.invoke({"app.py": "requests.get(url, verify=False)\n" * count})
            values.append(self.area(result, "deployment")["score"])
        self.assertEqual(values, [69, 63, 56, 53])

    def test_repetition_of_one_weakness_is_bounded(self):
        # 25 + 12.5 + 6.25 + ... approaches 50: one repeated pattern in a large
        # repository cannot alone exhaust an area.
        _, result = self.invoke({"app.py": "requests.get(url, verify=False)\n" * 40})
        self.assertEqual(self.area(result, "deployment")["score"], 50)

    def test_single_non_critical_weakness_never_gives_the_lowest_rating(self):
        for severity in ("high", "medium", "low"):
            value = assessment.deductions([{"criterion": "sample", "severity": severity, "file": "example", "line": 1}])[0]
            self.assertGreaterEqual(value, 50, severity)
        self.assertEqual(assessment.deductions([{"criterion": "sample", "severity": "critical", "file": "example", "line": 1}])[0], 49)

    def test_unrelated_passes_do_not_offset_a_serious_weakness(self):
        base = {"app.py": "requests.get(url, verify=False)\n"}
        _, first = self.invoke(base)
        _, second = self.invoke({**base, "other.py": "ast.literal_eval(value)\n" * 100})
        self.assertEqual(self.area(first, "deployment")["score"], self.area(second, "deployment")["score"])

    def test_constant_dynamic_and_external_execution_have_distinct_evidence(self):
        for text, expected, disposition in (
            ("eval('1 + 1')", None, "neutral"),
            ("eval(payload)", 88, "review"),  # high review hint: half of 25
            ("eval(input())", 69, None),
        ):
            with self.subTest(text=text):
                _, result = self.invoke({"app.py": text + "\n"})
                self.assertEqual(self.area(result, "data")["score"], expected)
                if disposition:
                    self.assertEqual(result["review_hints"][0]["disposition"], disposition)

    def test_positive_score_requires_independent_controls_and_no_known_gap(self):
        files = {"app.py": "ast.literal_eval(value)\ncursor.execute('SELECT 1')\n"}
        _, result = self.invoke(files)
        self.assertEqual(self.area(result, "data")["score"], 100)
        self.assertFalse(self.area(result, "data")["partial"])
        # A review hint or a known gap leaves only a partial, indicative value.
        _, result = self.invoke({**files, "other.py": "eval(payload)\n"})
        self.assertEqual((self.area(result, "data")["score"], self.area(result, "data")["partial"]), (88, True))
        _, result = self.invoke(files, "--checks", "PY-EXEC,PY-SQL")
        self.assertEqual((self.area(result, "data")["score"], self.area(result, "data")["partial"]), (100, True))

    def test_new_ranges_make_small_deductions_and_fixes_visible(self):
        def row(severity, index):
            return {"criterion": "sample", "severity": severity, "file": "example", "line": index}
        self.assertEqual(assessment.deductions([row("low", 1)])[0], 98)
        self.assertEqual(assessment.deductions([row("medium", 1)])[0], 92)
        self.assertEqual(assessment.deductions([row("medium", 1), row("medium", 2)])[0], 88)

    def test_unverified_claim_peek_is_a_review_hint_but_disabled_verification_is_not(self):
        peek = "import jwt\npayload = jwt.decode(token, options={'verify_signature': False})\n"
        _, result = self.invoke({"app.py": peek})
        self.assertEqual([(h["rule"], h["disposition"]) for h in result["review_hints"]], [("PY-JWT", "review")])
        self.assertEqual(self.area(result, "identity")["score"], 88)
        for text in (
            "import jwt\npayload = jwt.decode(token, key, options={'verify_signature': False})\n",
            "import jwt\npayload = jwt.decode(token, algorithms=['none'])\n",
        ):
            with self.subTest(text=text):
                _, result = self.invoke({"app.py": text})
                self.assertEqual(self.area(result, "identity")["score"], 69)
        go = 'package a\n\nfunc f(raw string) {\n\tparser.ParseUnverified(raw, &claims)\n}\n'
        _, result = self.invoke({"a.go": go})
        self.assertEqual([(h["rule"], h["disposition"]) for h in result["review_hints"]], [("GO-JWT", "review")])

    def test_fast_digest_before_a_password_kdf_is_a_pre_hash(self):
        text = (
            "import hashlib\n\nclass H(PBKDF2PasswordHasher):\n"
            "    def encode(self, password, salt):\n"
            "        digest = hashlib.sha512(password.encode()).digest()\n"
            "        return self.pbkdf2_round(digest, salt)\n"
        )
        _, result = self.invoke({"app.py": text})
        self.assertIn(("PASSWORD-HASH", "neutral"), [(h["rule"], h["disposition"]) for h in result["review_hints"]])
        self.assertEqual(self.area(result, "identity")["breakdown"], [])
        plain = "import hashlib\n\ndef store(password):\n    return hashlib.sha512(password.encode()).hexdigest()\n"
        _, result = self.invoke({"app.py": plain})
        self.assertEqual(self.area(result, "identity")["score"], 69)

    def test_tls_disabled_behind_an_explicit_opt_in_is_a_review_hint(self):
        go = (
            "package a\n\nfunc build(r *R) {\n\tif r.ignoreTLSErrors {\n"
            "\t\ttransport.TLSClientConfig = &tls.Config{\n\t\t\tInsecureSkipVerify: true,\n\t\t}\n\t}\n}\n"
        )
        py = "import requests\n\ndef get(self, url):\n    if self.insecure:\n        return requests.get(url, verify=False)\n"
        for path, text in (("a.go", go), ("app.py", py)):
            with self.subTest(path=path):
                _, result = self.invoke({path: text})
                self.assertEqual(self.area(result, "deployment")["score"], 88)
                self.assertTrue(self.area(result, "deployment")["partial"])
        unguarded = "import requests\n\ndef get(self, url):\n    if ready:\n        return requests.get(url, verify=False)\n"
        _, result = self.invoke({"app.py": unguarded})
        self.assertEqual(self.area(result, "deployment")["score"], 69)

    def test_review_hints_deduct_half_without_severity_cap(self):
        def row(severity, index, review=True):
            return {"criterion": "sample", "severity": severity, "file": "example", "line": index, "review": review}
        value, rows, cap, _ = assessment.deductions([row("high", 1)])
        self.assertEqual((value, cap, rows[0]["points"], rows[0]["deduction"]), (88, 100, 12.5, 12.5))
        self.assertEqual(assessment.deductions([row("critical", 1)])[:3:2], (75, 100))
        # A confirmed finding comes first in its criterion and keeps its cap.
        value, rows, cap, _ = assessment.deductions([row("high", 1), row("high", 2, review=False)])
        self.assertEqual((value, cap, [r.get("review") for r in rows]), (69, 69, [False, True]))

    def test_review_weight_is_validated(self):
        for weight in (0, -0.5, 1.5, True, "0.5", None):
            with self.subTest(weight=weight), patch.dict(assessment.CONFIG, review_weight=weight):
                with self.assertRaises(ValueError):
                    assessment.validate_policy()

    def test_policy_keeps_single_weaknesses_out_of_the_lowest_rating(self):
        for deductions, caps in (
            ({"critical": 61, "high": 51, "medium": 8, "low": 2}, None),  # one high below 50
            (None, {"critical": 49, "high": 70, "medium": 100, "low": 100}),  # high reaches OK
            (None, {"critical": 50, "high": 69, "medium": 100, "low": 100}),  # critical above Very bad
        ):
            changes = {k: v for k, v in (("deductions", deductions), ("caps", caps)) if v}
            with self.subTest(**changes), patch.dict(assessment.CONFIG, changes):
                with self.assertRaises(ValueError):
                    assessment.validate_policy()

    def test_java_sql_concatenation_alone_gives_a_partial_indication(self):
        text = 'class R { void f(String u) { em.createQuery("SELECT a FROM t WHERE u = " + u); } }\n'
        _, result = self.invoke({"src/main/java/app/R.java": text})
        data = self.area(result, "data")
        self.assertEqual((data["score"], data["partial"], data["independent_weaknesses"]), (88, True, 0))
        self.assertEqual([(r["rules"], r["review"]) for r in data["breakdown"]], [(["JVM-SQL"], True)])
        self.assertIn("(review hint)", data["reason"])
        self.assertTrue(result["overall"]["partial"])
        self.assertEqual(score.render(result), "Review hints only: 88/100 · 1 of 5 areas rated")
        details = score.render(result, details=True, style=Style(color=False, unicode=False, width=200))
        self.assertIn("-12.5 points, review hint", details)
        self.assertIn("Partial overall score, indicative only: 1 of 5 areas rated;", details)
        self.assertIn("review hints are unconfirmed", details)

    def test_review_driven_value_below_threshold_stays_partial(self):
        # Independent unconfirmed weaknesses add up; repetition of one is bounded.
        _, result = self.invoke({"app.py": (
            "eval(payload)\nsubprocess.run(cmd, shell=True)\n"
            "cursor.execute('SELECT ' + name)\npickle.loads(data)\n"
        )})
        data = self.area(result, "data")
        self.assertLess(data["score"], 70)
        self.assertTrue(data["partial"])
        self.assertTrue(result["overall"]["partial"])

    def test_confirmed_value_below_threshold_stays_conclusive(self):
        _, result = self.invoke({"app.py": "eval(input())\neval(payload)\n"})
        data = self.area(result, "data")
        self.assertEqual(data["score"], 69)  # 75 capped at 69 confirmed, then the hint at 12.5 / 2
        self.assertFalse(data["partial"])
        self.assertNotIn("partial", result["overall"])
        self.assertEqual(score.render(result), "69/100 (Needs improvement)")

    def test_review_hints_change_the_displayed_unfavorable_band(self):
        _, result = self.invoke({"app.py": (
            "eval(input())\nsubprocess.run(cmd, shell=True)\n"
            "cursor.execute('SELECT ' + name)\npickle.loads(data)\n"
        )})
        data = self.area(result, "data")
        self.assertEqual((data["confirmed_score"], data["score"], data["partial"]), (69, 38, True))
        self.assertEqual(score.render(result), "69/100 (Needs improvement) · with review hints 38/100")
        details = score.render(result, details=True)
        self.assertIn("Scored findings alone: 69/100 (Needs improvement).", details)
        self.assertIn("Including review hints: 38/100.", details)

    def test_another_area_can_establish_the_same_unfavorable_overall_band(self):
        _, result = self.invoke({"app.py": (
            "eval(input())\nsubprocess.run(cmd, shell=True)\npickle.loads(data)\n"
            + "requests.get(url, verify=False)\n" * 3
        )})
        data = self.area(result, "data")
        deployment = self.area(result, "deployment")
        self.assertEqual((data["score"], data["confirmed_score"], data["partial"]), (50, 69, True))
        self.assertEqual((deployment["score"], deployment["partial"]), (56, False))
        self.assertEqual(score.render(result), "56/100 (Bad) · with review hints 50/100")

    def test_partial_reason_names_its_causes(self):
        def area(score_value, gaps=(), review=False, applicable=True):
            return {"applicable": applicable, "score": score_value, "gaps": list(gaps),
                    "breakdown": [{"review": True}] if review else []}

        causes = assessment.partial_causes([
            area(100, ["resource-authorization: requires design or access-flow review"]),
            area(80, ["injection: context requires review"], review=True),
            area(None), area(None, applicable=False),
        ])
        self.assertEqual(causes, ["2 of 3 areas rated", "access to individual resources needs manual review",
                                  "review hints are unconfirmed"])
        self.assertEqual(assessment.partial_causes([area(100, ["Gradle: artifact integrity is not established"])]),
                         ["some evidence is incomplete"])

    def test_design_defect_limits_overall_despite_safe_implementation(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "spec": {
            "volumes": [{"name": "engine", "hostPath": {"path": "/var/run/docker.sock"}}],
            "containers": [{"name": "worker", "volumeMounts": [{"name": "engine", "mountPath": "/engine"}]}],
        }}
        _, result = self.invoke({"pod.json": json.dumps(pod), "app.py": "ast.literal_eval(value)\ncursor.execute('SELECT 1')\n"})
        self.assertEqual(self.area(result, "data")["rating"], "Very good")
        self.assertEqual(self.area(result, "architecture")["rating"], "Needs improvement")
        self.assertEqual(result["overall"]["rating"], "Needs improvement")
        self.assertIn("Architecture", result["overall"]["reason"])
        pod["spec"]["containers"][0]["volumeMounts"] = []
        _, result = self.invoke({"pod.json": json.dumps(pod)})
        self.assertIsNone(self.area(result, "architecture")["score"])

    def test_declared_isolation_can_score_supported_criteria_without_certifying_wider_architecture(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "spec": {"containers": [{"securityContext": {
            "privileged": False, "allowPrivilegeEscalation": False,
            "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]},
        }}]}}
        _, result = self.invoke({"pod.json": json.dumps(pod)})
        area = self.area(result, "architecture")
        self.assertEqual(area["score"], 100)
        self.assertIn("isolation", area["controls"])
        self.assertIn("privileges", area["controls"])
        self.assertTrue(area["limitations"])
        self.assertFalse(any("requires design or access-flow review" in gap for gap in area["gaps"]))
        self.assertEqual((result["overall"]["rating"], result["overall"]["partial"]), ("Very good", True))

    def test_malformed_design_values_never_create_positive_evidence(self):
        for value in ({"apiVersion": []}, {"apiVersion": "v1", "kind": {}},
                      {"apiVersion": "v1", "kind": "Pod", "spec": {"containers": "not a list"}}):
            result = score_design.inspect({"pod.json": {"text": json.dumps(value)}}, Budget())
            self.assertFalse(any(r["status"] == "satisfied" for r in result))

    def test_invalid_combinations_rejected_before_scan(self):
        for flag in ("--staged", "--quiet", "--list-rules"):
            with self.subTest(flag=flag), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    score.main(["--score", flag, "/nonexistent"])
                self.assertEqual(caught.exception.code, 2)

    def test_compact_output_and_details_keep_the_same_evidence_based_score(self):
        _, result = self.invoke({"app.py": "requests.get(url, verify=False)\n"})
        self.assertEqual(score.render(result), "69/100 (Needs improvement)")
        text = score.render(result, details=True)
        self.assertNotIn("partial", text)
        self.assertNotIn("(E)", text)
        self.assertEqual(sum(title in text for title in ("Architecture & isolation", "Identity & access", "Data & processing", "Dependencies & supply chain", "Deployment & operations", "AI & agents")), 6)
        self.assertIn("69/100 (Needs improvement)", text)
        self.assertEqual(text.count("░"), 3)
        self.assertIn("After deductions: 75/100. Severity cap: 69/100.", text)

    def test_compact_output_labels_partial_positive_evidence(self):
        for files, expected in (
            ({"README.md": "Example\n"}, "Not assessed"),
            ({"app.py": "ast.literal_eval(value)\ncursor.execute('SELECT 1')\n"}, "100/100 (Very good) · 1 of 5 areas rated"),
        ):
            _, result = self.invoke(files)
            self.assertEqual(score.render(result), expected)

    def test_detail_output_groups_repeated_findings_and_retains_full_json_evidence(self):
        _, result = self.invoke({"app.py": "requests.get(url, verify=False)\n" * 20})
        details = score.render(result, details=True)
        self.assertEqual(len(self.area(result, "deployment")["breakdown"]), 20)
        self.assertEqual(details.count("PY-TLS ·"), 1)
        self.assertIn("(+19 more)", details)
        self.assertNotIn("Calculation:", details)
        self.assertIn("50/100 (Bad)", score.render(result))

    def test_detail_style_supports_color_plain_and_ascii_bars(self):
        _, result = self.invoke({"app.py": "requests.get(url, verify=False)\n"})
        self.assertIn("\x1b[", score.render(result, details=True, style=Style(color=True)))
        plain = score.render(result, details=True, style=Style())
        self.assertNotIn("\x1b[", plain)
        ascii_text = score.render(result, details=True, style=Style(unicode=False))
        self.assertIn("[#######---]", ascii_text)
        self.assertNotIn("░", ascii_text)
        self.assertNotIn("—", ascii_text)
        with patch.dict(os.environ, {"TERM": "xterm", "NO_COLOR": "1"}):
            stream = io.StringIO()
            stream.isatty = lambda: True
            self.assertFalse(Style.detect(stream).color)

    def test_cloud_inventory_is_bounded_in_details_and_complete_in_json(self):
        source = '\n'.join(f'resource "aws_db_instance" "db{index}" {{}}' for index in range(12))
        _, result = self.invoke({"main.tf": source})
        self.assertEqual(len(result["architecture"]["iac"]["resources"]), 12)
        details = score.render(result, details=True)
        self.assertEqual(details.count("AWS database: aws_db_instance"), 3)
        self.assertIn("+9 resource declarations in JSON/YAML", details)

    def test_terminal_control_sequences_are_encoded_in_new_output(self):
        _, result = self.invoke({"app.py": "requests.get(url, verify=False)\n"})
        self.area(result, "deployment")["breakdown"][0]["file"] = "unsafe\x1b[2J.py"
        self.assertNotIn("\x1b", score.render(result, details=True))

    def test_failure_keeps_findings_but_never_claims_completion(self):
        with failed_scan():
            status, result = self.invoke({"app.py": "requests.get(url, verify=False)\n"})
        self.assertEqual(status, 1)
        self.assertEqual(result["verdict"], "incomplete")
        self.assertEqual(self.area(result, "deployment")["score"], 69)
        self.assertEqual(score.render(result), "69/100 (Needs improvement)")
        details = score.render(result, details=True)
        self.assertEqual(details.count("Assessment incomplete"), 1)

    def test_unread_files_are_reported_but_leave_the_assessment_best_effort(self):
        # A file the scanner cannot parse (Python 2 here) or does not read (oversized),
        # in application code or assets, stays visible but does not make the indicative
        # assessment incomplete.
        for path, source, notice in (
            ("bad.py", "print 'python 2'\n", "1 file could not be parsed (bad.py)"),
            ("lib/files/decrypt.py", "print 'python 2'\n", "1 file could not be parsed (lib/files/decrypt.py)"),
            ("assets/three.js", OVERSIZED, "1 source item excluded (assets/three.js)"),
        ):
            with self.subTest(path=path):
                status, result = self.invoke({"app.py": "requests.get(url, verify=False)\n", path: source})
                self.assertEqual(status, 2)
                self.assertNotEqual(result["verdict"], "incomplete")
                self.assertEqual(self.area(result, "deployment")["score"], 69)
                self.assertNotIn("Required source processing did not complete",
                                 self.area(result, "deployment")["gaps"])
                self.assertEqual(score.render(result), "69/100 (Needs improvement)")
                details = score.render(result, details=True)
                self.assertNotIn("Assessment incomplete", details)
                self.assertIn(notice, " ".join(details.split()))

    def test_details_omit_internal_states_without_changing_structured_evidence(self):
        _, result = self.invoke({"app.py": "requests.get(url, verify=False)\n", "other.py": "eval(payload)\n"}, "--details")
        before = json.dumps(result, sort_keys=True)
        details = score.render(result, details=True)
        for internal in ("Score: 100 -", "severity limit", "rounded once", "floor 0", "Open:",
                         "Supported criteria:", "Evidence: limited", "unresolved check", "context only",
                         "no proof of absence", "none recognized", "Source:", "Excluded:"):
            self.assertNotIn(internal, details)
        self.assertIn("PY-TLS", details)
        self.assertIn("app.py:1", details)
        self.assertIn("manual review", details)
        self.assertIn("calculations and check results: --json or --yaml", details)
        self.assertTrue(any(row["gaps"] for row in result["subscores"]))
        self.assertTrue(any(row["controls"] for row in result["subscores"]) or result["review_hints"])
        self.assertEqual(json.dumps(result, sort_keys=True), before)


class SourceSelectionTests(Invocation, unittest.TestCase):
    """Large repositories keep a score from a bounded, prioritized sample."""

    def test_unsupported_files_do_not_count_toward_the_file_limit(self):
        files = {f"docs/page{i}.md": "text\n" for i in range(5)}
        files["app.py"] = "requests.get(url, verify=False)\n"
        with patch.object(score_sources, "MAX_FILES", 1):
            status, result = self.invoke(files)
        self.assertEqual(status, 2)
        self.assertEqual(self.area(result, "deployment")["score"], 69)
        self.assertEqual(result["coverage"]["selection_limits"], {})

    def test_sources_beyond_the_limits_stay_unread_and_are_reported(self):
        files = {"app.py": "requests.get(url, verify=False)\n", "zz.py": "x = 1\n",
                 "tests/test_app.py": "eval(payload)\n"}
        for limit, value, reason in (("MAX_FILES", 1, "source file limit"),
                                     ("MAX_BYTES", 35, "source byte limit")):
            with self.subTest(limit=limit), patch.object(score_sources, limit, value):
                status, result = self.invoke(files)
                self.assertEqual(status, 2)
                self.assertNotEqual(result["verdict"], "incomplete")
                self.assertEqual(self.area(result, "deployment")["score"], 69)
                self.assertEqual(result["coverage"]["selection_limits"], {reason: 1})
                self.assertIn({"file": "zz.py", "reason": reason}, result["exclusions"])
                self.assertIn({"file": "tests/test_app.py", "reason": "test or example"},
                              result["exclusions"])
                self.assertEqual(result["findings"][0]["file"], "app.py")


class DetailPresentationTests(Invocation, unittest.TestCase):
    def test_incomplete_status_precedes_overview_and_keeps_all_coverage_details(self):
        with failed_scan():
            status, result = self.invoke({"app.py": "requests.get(url, verify=False)\n"}, "--details")
        before = json.dumps(result, sort_keys=True)
        self.assertEqual(status, 1)
        for width in (60, 100, 120):
            for unicode in (False, True):
                with self.subTest(width=width, unicode=unicode):
                    plain = score.render(result, details=True, style=Style(width=width, unicode=unicode))
                    colored = score.render(result, details=True,
                                           style=Style(color=True, width=width, unicode=unicode))
                    self.assertEqual(re.sub(r"\x1b\[[0-9;]*m", "", colored), plain)
                    self.assertEqual(plain.count("Assessment incomplete"), 1)
                    self.assertLess(plain.index("Assessment incomplete"), plain.index("Overview"))
                    self.assertIn("\x1b[33mAssessment incomplete", colored)
                    normalized = " ".join(plain.split())
                    for detail in ("1 file checked", "1 finding",
                                   "PY-TLS", "app.py:1", "(-25.0 points)",
                                   "runtime protection remains unverified",
                                   "deductions accumulate; minimum score 0"):
                        self.assertIn(detail, normalized)
        self.assertEqual(before, json.dumps(result, sort_keys=True))
        self.assertEqual(score.render(result), "69/100 (Needs improvement)")

    def test_unrated_headers_have_no_bar_and_rated_bars_keep_neutral_remainder(self):
        _, result = self.invoke({"app.py": "requests.get(url, verify=False)\n"})
        for unicode in (False, True):
            style = Style(unicode=unicode)
            details = score.render(result, details=True, style=style)
            for row in result["subscores"]:
                header = next(line for line in details.splitlines() if line.startswith(row["title"]))
                self.assertIn(row["rating"], header)
                if row["score"] is None:
                    self.assertNotRegex(header, r"[█░\[\]#]")
                else:
                    self.assertIn(style.bar(row["score"]), header)
        colored = Style(color=True).bar(59)
        self.assertIn("\x1b[31m██████\x1b[0m", colored)
        self.assertIn("\x1b[2m░░░░\x1b[0m", colored)

    def test_width_aware_runtime_and_history_rows(self):
        _, result = self.invoke({"app.py": "eval(payload)\n"}, "--details")
        overview = result["overview"]
        overview["runtimes"] = [
            {"runtime": "Node.js", "version": "20.19.2", "file": "infrastructure/Dockerfile", "line": 1},
            {"runtime": "Node.js", "version": "22 - 26", "file": "package.json", "line": 211},
            {"runtime": "Node.js", "version": "24", "file": "Dockerfile", "line": 1},
        ]
        overview["development"]["history"] = {
            "branches": 12, "commits": 9, "ref": "default branch", "with_request_marker": 0,
            "other_merges": 1, "without_marker": 8, "authors": 4, "latest_commit": "2026-10-23",
        }
        before = json.dumps(result, sort_keys=True)
        for width in (60, 100, 120):
            output = score.render(result, details=True, style=Style(width=width))
            normalized = " ".join(output.split())
            for runtime in overview["runtimes"]:
                self.assertIn(f"{runtime['runtime']} {runtime['version']} "
                              f"({runtime['file']}:{runtime['line']})", normalized)
            self.assertIn("Branches 12", normalized)
            self.assertIn("last 9 commits on default branch: 0 with a pull/merge request marker, "
                          "1 other merge; 4 authors, latest 2026-10-23", normalized)
            self.assertRegex(output, r"(?m)^ +Node\.js 24 \(Dockerfile:1\)$")
        self.assertEqual(before, json.dumps(result, sort_keys=True))
        overview["runtimes"] = overview["runtimes"][2:]
        overview["development"]["history"]["ref"] = "HEAD"
        overview["development"]["history"]["latest_commit"] = ""
        short = score.render(result, details=True, style=Style(width=160))
        self.assertRegex(short, r"(?m)^ +Runtimes +Node\.js 24 \(Dockerfile:1\)$")
        self.assertRegex(short, r"(?m)^ +Commits +last 9 commits on HEAD: 0 with a pull/merge request marker")

    def test_overview_starts_with_the_stack_and_names_only_real_gaps(self):
        pom = ("<project><parent><groupId>org.springframework.boot</groupId>"
               "<artifactId>spring-boot-starter-parent</artifactId><version>4.0.0</version></parent>"
               "<dependencies><dependency><groupId>org.springframework.boot</groupId>"
               "<artifactId>spring-boot-starter-web</artifactId></dependency>"
               "<dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId></dependency>"
               "</dependencies></project>\n")
        generated = "@RestController\nclass A implements ItemsApi { public Item get() { return null; } }\n"
        _, result = self.invoke({"pom.xml": pom, "src/main/java/a/A.java": generated}, "--details")
        output = score.render(result, details=True)
        self.assertLess(output.index("Technology stack:"), output.index("Code:"))
        self.assertRegex(output, r"(?m)^ +Frontend +none recognized$")
        self.assertRegex(output, r"(?m)^ +Backend +Spring Boot 4$")
        self.assertRegex(output, r"(?m)^ +Routes +none recognized; may be generated")
        self.assertRegex(output, r"(?m)^ +Persistence +SQL \(postgresql\)$")
        self.assertNotIn("Not checked", output)
        self.assertEqual(result["overview"]["routes"]["total"], 0)
        self.assertEqual([r["technology"] for r in result["architecture"]["persistence"]],
                         ["org.postgresql:postgresql"])

        _, result = self.invoke({"requirements.txt": "django==5.0\n", "app.py": "x = 1\n", "a.php": "<?php\n"}, "--details")
        self.assertRegex(score.render(result, details=True),
                         r"(?m)^ +Not checked +PHP \(no rules\), Django routes$")

    def test_unrated_areas_say_what_would_rate_them(self):
        self.assertEqual(set(assessment.RATED_FROM), {d["id"] for d in assessment.CONFIG["domains"]})
        repository = ("interface R extends JpaRepository<X, Long> {\n"
                      '  @Query("select x from X x where x.id = :id") X f(Long id);\n}\n')
        _, result = self.invoke({"src/main/java/a/R.java": repository}, "--details")
        self.assertIsNone(self.area(result, "architecture")["score"])
        text = " ".join(score.render(result, details=True).split())
        self.assertIn("Needs at least one of: a request value followed into a database query", text)
        self.assertIn("1 query call recognized, but not rated here: no request value was followed into a query.", text)
        self.assertNotIn("source could not be checked", text)

        _, result = self.invoke({"a.php": "<?php\n"}, "--details")
        text = " ".join(score.render(result, details=True).split())
        self.assertIn("Part of the application source could not be checked.", text)
        self.assertIn("No AI use was recognized, but part of the application source could not be checked.", text)
        self.assertNotIn("not rated here", text)

        _, result = self.invoke({"app.py": "cursor.execute(build_query())\n"}, "--details")
        self.assertIsNone(self.area(result, "data")["score"])
        text = " ".join(score.render(result, details=True).split())
        self.assertIn("Found, but unclear without manual review: query binding.", text)


class EndpointTests(Invocation, unittest.TestCase):
    def test_spring_properties_and_resource_server_retain_realm_urls(self):
        _, result = self.invoke({"application.properties": "spring.security.oauth2.resourceserver.jwt.issuer-uri=https://login.example/realms/team\n"}, "--details")
        providers = result["architecture"]["identity_providers"]
        self.assertEqual(providers[0]["url"], "https://login.example/realms/team")
        self.assertEqual(providers[0]["technology"], "Keycloak-compatible endpoint")
        self.assertIn(providers[0]["url"], score.render(result, details=True))

    def test_keycloak_adapter_resolves_its_realm_without_discovery(self):
        _, result = self.invoke({"keycloak.json": json.dumps({"auth-server-url": "https://sso.example/auth", "realm": "staff"})})
        self.assertEqual(result["architecture"]["identity_providers"][0]["url"], "https://sso.example/auth/realms/staff")

    def test_maven_literal_property_and_gradle_artifact_repositories(self):
        _, result = self.invoke({
            "pom.xml": '<project><properties><repo.base>https://packages.example</repo.base></properties><repositories><repository><url>${repo.base}/repository/releases/</url></repository></repositories></project>',
            "settings.gradle.kts": 'repositories { maven { url = uri("https://packages.example/artifactory/libs") } }\n',
        })
        repos = result["architecture"]["artifact_repositories"]
        self.assertEqual({r["url"] for r in repos}, {"https://packages.example/repository/releases/", "https://packages.example/artifactory/libs"})
        self.assertEqual({r["evidence"] for r in repos}, {"configured"})

    def test_lockfiles_name_repository_endpoints_not_package_paths(self):
        _, result = self.invoke({"package-lock.json": json.dumps({"packages": {
            "node_modules/demo": {"resolved": "https://packages.example/repository/npm-group/demo/-/demo-1.tgz"}
        }})})
        repos = result["architecture"]["artifact_repositories"]
        self.assertEqual(repos[0]["url"], "https://packages.example/repository/npm-group/")
        self.assertEqual(repos[0]["evidence"], "lockfile")

    def test_endpoints_never_disclose_userinfo_query_or_credential_bearing_paths(self):
        marker = "SYNTHETIC_PRIVATE_VALUE"
        value = f"https://user:{marker}@packages.example/{marker}?token={marker}#{marker}"
        _, result = self.invoke({"requirements.txt": f"--index-url {value}\n", "application.properties": f"quarkus.oidc.auth-server-url={value}\n"})
        self.assertNotIn(marker, json.dumps(result))
        self.assertEqual(score_profiles.endpoint_url("https://sso.example/realms/office"), "https://sso.example/realms/office")

    def test_unresolved_and_duplicate_settings_are_not_guessed(self):
        _, result = self.invoke({"application.properties": "quarkus.oidc.auth-server-url=https://one.example\nquarkus.oidc.auth-server-url=https://two.example\n"})
        self.assertIsNone(result["architecture"]["identity_providers"][0]["url"])

    def test_xml_entities_are_not_loaded(self):
        source = '<!DOCTYPE project [<!ENTITY x SYSTEM "file:///etc/passwd">]><project><repositories><repository><url>&x;</url></repository></repositories></project>'
        self.assertEqual(score_profiles.artifact_repositories({"pom.xml": {"text": source}}, Budget()), [])

    def test_maven_mirror_urls_are_recognized_without_server_credentials(self):
        _, result = self.invoke({"settings.xml": '<settings><servers><server><password>SYNTHETIC_PRIVATE_VALUE</password></server></servers><mirrors><mirror><url>https://packages.example/repository/public/</url></mirror></mirrors></settings>'})
        self.assertEqual(result["architecture"]["artifact_repositories"][0]["url"], "https://packages.example/repository/public/")
        self.assertNotIn("SYNTHETIC_PRIVATE_VALUE", json.dumps(result))

    def test_sensitive_repository_config_remains_unread_and_visible_as_gap(self):
        _, result = self.invoke({".npmrc": "registry=https://packages.example/\n_authToken=SYNTHETIC_PRIVATE_VALUE\n"})
        self.assertFalse(result["architecture"]["artifact_repositories"])
        self.assertEqual(result["architecture"]["artifact_repository_gaps"][0]["file"], ".npmrc")
        self.assertNotIn("SYNTHETIC_PRIVATE_VALUE", json.dumps(result))

    def test_unrelated_or_ambiguous_repository_urls_are_not_claimed(self):
        for path, text in (
            ("build.gradle", 'task docs { def url = "https://docs.example/artifactory/usage/" }'),
            ("pyproject.toml", '[[tool.poetry.source]]\nurl="https://one.example"\nurl="https://two.example"\n'),
            ("pom.xml", '<project><repositories><repository><url>https://one.example</url><url>https://two.example</url></repository></repositories></project>'),
        ):
            with self.subTest(path=path):
                self.assertEqual(score_profiles.artifact_repositories({path: {"text": text}}, Budget()), [])


class ArchitectureAndSupplyChainTests(Invocation, unittest.TestCase):
    def gradle_files(self):
        return {
            "settings.gradle": 'rootProject.name = "example"\n',
            "build.gradle": 'plugins { id "java" }\ndependencyLocking {\n    lockAllConfigurations()\n}\n'
                            'dependencies {\n    implementation "org.example:lib:1.0.0"\n}\n',
            "gradle.lockfile": "org.example:lib:1.0.0=compileClasspath\n",
            "gradle/verification-metadata.xml": '<?xml version="1.0"?>\n<verification-metadata/>\n',
            "src/main/java/app/A.java": "class A {}\n",
        }

    def gradle_controls(self, result):
        profile = next(p for p in result["architecture"]["supply_chain"] if p["ecosystem"] == "Gradle")
        return {row["criterion"]: row["status"] for row in profile["controls"]}

    def test_gradle_locking_and_verification_give_a_complete_dependency_basis(self):
        _, result = self.invoke(self.gradle_files())
        dependencies = self.area(result, "dependencies")
        self.assertEqual((dependencies["score"], dependencies["partial"], dependencies["gaps"]), (100, False, []))
        self.assertEqual(dependencies["controls"], ["gradle-artifact-integrity", "gradle-locked-resolution"])
        details = score.render(result, details=True, style=Style(color=False, unicode=False, width=200))
        self.assertIn("Gradle dependency checks", details)
        self.assertIn("All configurations locked", details)

    def test_gradle_controls_need_enforcement_and_unrelaxed_verification(self):
        cases = (
            ("no lockfile", {"gradle.lockfile": None}, "gradle-locked-resolution"),
            ("locking not declared", {"build.gradle": 'dependencies {\n    implementation "org.example:lib:1.0.0"\n}\n'}, "gradle-locked-resolution"),
            ("lenient lock mode", {"build.gradle": 'dependencyLocking {\n    lockAllConfigurations()\n    lockMode = LockMode.LENIENT\n}\n'
                                                   'dependencies {\n    implementation "org.example:lib:1.0.0"\n}\n'}, "gradle-locked-resolution"),
            ("CI rewrites locks", {".github/workflows/b.yml": "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                                                             "      - run: ./gradlew build --write-locks\n"}, "gradle-locked-resolution"),
            ("no verification metadata", {"gradle/verification-metadata.xml": None}, "gradle-artifact-integrity"),
            ("lenient verification", {"gradle.properties": "org.gradle.dependency.verification=lenient\n"}, "gradle-artifact-integrity"),
        )
        for label, changes, criterion in cases:
            with self.subTest(label):
                files = {**self.gradle_files(), **changes}
                _, result = self.invoke({path: text for path, text in files.items() if text is not None})
                self.assertEqual(self.gradle_controls(result)[criterion], "not_assessed")
                dependencies = self.area(result, "dependencies")
                self.assertTrue(dependencies["score"] is None or dependencies["partial"])  # never complete

    def test_terraform_declared_cloud_resources_region_backend_and_controls(self):
        source = '''provider "aws" {
  region = "eu-central-1"
}
terraform {
  backend "s3" {
    bucket = "SYNTHETIC_PRIVATE_VALUE"
    encrypt = true
    use_lockfile = true
  }
}
resource "aws_ecs_service" "app" {}
resource "aws_db_instance" "db" {
  publicly_accessible = false
  storage_encrypted = true
}
resource "aws_security_group" "entry" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
    from_port = 443
    to_port = 443
  }
}
'''
        _, result = self.invoke({"main.tf": source})
        profile = result["architecture"]["iac"]
        self.assertEqual(profile["providers"][0]["region"], "eu-central-1")
        self.assertEqual({r["category"] for r in profile["resources"]}, {"container workload", "database", "network / ingress"})
        self.assertEqual(profile["state_backends"][0]["type"], "s3")
        self.assertEqual(profile["state_backends"][0]["locking"], "declared")
        db = next(row for row in profile["resources"] if row["category"] == "database")
        self.assertEqual(db["properties"]["storage-encryption"], "enabled")
        self.assertNotIn("SYNTHETIC_PRIVATE_VALUE", json.dumps(profile))
        rendered = score.render(result, details=True)
        self.assertIn("Declared deployment targets: AWS, Terraform", rendered)
        self.assertIn("AWS region: eu-central-1", rendered)
        self.assertIn("Terraform state backend: s3", rendered)

    def test_iac_comments_heredocs_and_dynamic_values_do_not_establish_facts(self):
        source = '''/* provider "aws" {} */
locals {
  example = <<EOT
provider "azurerm" {}
resource "aws_db_instance" "fake" {}
EOT
}
provider "google" { region = var.region }
resource "google_sql_database_instance" "db" {
  publicly_accessible = var.public
}
'''
        _, result = self.invoke({"main.tf": source})
        profile = result["architecture"]["iac"]
        self.assertEqual([row["technology"] for row in profile["providers"]], ["GCP"])
        self.assertIsNone(profile["providers"][0]["region"])
        self.assertEqual(len(profile["resources"]), 1)
        self.assertEqual(profile["resources"][0]["properties"]["public-access"], "unresolved")
        self.assertNotIn("AWS", {r["technology"] for r in result["architecture"]["deployment"]})

    def node_files(self):
        import base64

        return {
            "package.json": json.dumps({"dependencies": {"example": "1.0.0"}}),
            "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
                "": {"dependencies": {"example": "1.0.0"}},
                "node_modules/example": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/example/-/example-1.0.0.tgz", "integrity": "sha512-" + base64.b64encode(b"\x00" * 64).decode()},
            }}),
            ".github/workflows/build.yml": "jobs:\n  build:\n    steps:\n      - run: npm ci\n",
        }

    def test_node_quality_combines_lock_consistency_integrity_and_ci(self):
        _, result = self.invoke(self.node_files())
        profile = result["architecture"]["supply_chain"][0]
        statuses = {r["criterion"]: r["status"] for r in profile["controls"]}
        self.assertEqual(statuses["node-lock-consistency"], "supported")
        self.assertEqual(statuses["node-artifact-integrity"], "supported")
        self.assertEqual(statuses["node-locked-install"], "supported")
        self.assertEqual(self.area(result, "dependencies")["score"], 100)
        details = score.render(result, details=True)
        for text in ("Node.js dependency checks:", "Manifest and lock", "Consistent", "Locked installation",
                     "Declared in CI or container build", "Artifact hashes", "Declared for inspected registry artifacts"):
            self.assertIn(text, details)
        self.assertNotIn("node-lock-consistency", details)
        self.assertNotIn("not_assessed", details)

    def test_node_manifest_drift_withholds_positive_dependency_score(self):
        files = self.node_files()
        files["package.json"] = json.dumps({"dependencies": {"example": "2.0.0"}})
        _, result = self.invoke(files)
        # The drift is deducted, but leaves only a provisional (partial) value.
        self.assertTrue(self.area(result, "dependencies")["partial"])
        self.assertTrue(any(row["rule"] == "SC-NODE-LOCK-CONSISTENCY" for row in self.area(result, "dependencies")["breakdown"]))
        self.assertIn("Inconsistent", score.render(result, details=True))

    def test_unknown_supply_chain_results_remain_visible_without_raw_statuses(self):
        _, result = self.invoke({"package.json": json.dumps({"dependencies": {"example": "1.0.0"}})})
        details = score.render(result, details=True)
        for label in ("Lockfile", "Manifest and lock", "Locked installation", "Artifact hashes", "Install scripts"):
            self.assertIn(label, details)
        self.assertIn("Not assessed", details)
        self.assertNotIn("not_assessed", details)
        self.assertNotIn("node-lockfiles", details)
        self.assertTrue(all(row["status"] == "not_assessed" for row in result["architecture"]["supply_chain"][0]["controls"]))

    def test_architecture_evidence_is_displayed_with_locations_and_without_raw_gaps(self):
        for privileged in (True, False):
            with self.subTest(privileged=privileged):
                context = {"privileged": privileged, "allowPrivilegeEscalation": False,
                           "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]}}
                pod = {"apiVersion": "v1", "kind": "Pod", "spec": {"containers": [{"securityContext": context}]}}
                _, result = self.invoke({"pod.json": json.dumps(pod)})
                details = score.render(result, details=True)
                self.assertIn("pod.json:/spec/containers/0", details)
                self.assertNotIn("Open:", details)
                if privileged:
                    self.assertIn("HIGH", details)
                    self.assertIn("explicitly privileged", details)
                    self.assertEqual(self.area(result, "architecture")["score"], 69)
                else:
                    self.assertIn("OK", details)
                    self.assertIn("restricts privilege escalation", details)
                    self.assertEqual(self.area(result, "architecture")["score"], 100)

    def test_printed_install_command_is_not_enforcement(self):
        files = self.node_files()
        files[".github/workflows/build.yml"] = "jobs:\n  build:\n    steps:\n      - run: echo 'npm ci'\n"
        _, result = self.invoke(files)
        profile = result["architecture"]["supply_chain"][0]
        status = next(row["status"] for row in profile["controls"] if row["criterion"] == "node-locked-install")
        self.assertEqual(status, "not_assessed")
        self.assertIsNone(self.area(result, "dependencies")["score"])

    def test_python_hash_declarations_need_enforced_installation(self):
        files = {"requirements.txt": "example==1.0.0 --hash=sha256:" + "a" * 64 + "\n"}
        _, first = self.invoke(files)
        self.assertIsNone(self.area(first, "dependencies")["score"])
        files["Dockerfile"] = "FROM example@sha256:" + "a" * 64 + "\nRUN python -m pip install --require-hashes -r requirements.txt\n"
        _, result = self.invoke(files)
        profile = result["architecture"]["supply_chain"][0]
        statuses = {r["criterion"]: r["status"] for r in profile["controls"]}
        self.assertEqual(statuses["python-version-pins"], "supported")
        self.assertEqual(statuses["python-artifact-hashes"], "supported")
        self.assertEqual(statuses["python-locked-install"], "supported")
        self.assertEqual(self.area(result, "dependencies")["score"], 100)

    def test_install_examples_dry_runs_and_disabled_flags_are_not_enforcement(self):
        for command in ("npm exec -- echo 'npm ci'", "npm ci --dry-run", "npm ci --help",
                        "pnpm exec echo 'pnpm install --frozen-lockfile'",
                        "pnpm install --frozen-lockfile --frozen-lockfile=false"):
            with self.subTest(command=command):
                files = self.node_files()
                files[".github/workflows/build.yml"] = "jobs:\n  build:\n    steps:\n      - run: " + command + "\n"
                _, result = self.invoke(files)
                controls = result["architecture"]["supply_chain"][0]["controls"]
                self.assertEqual(next(c["status"] for c in controls if c["criterion"] == "node-locked-install"), "not_assessed")
                self.assertIsNone(self.area(result, "dependencies")["score"])

    def test_resolved_node_version_must_satisfy_manifest_constraint(self):
        for constraint, version in (("1.0.0", "9.0.0"), ("^1.0.0", "2.0.0"), ("~1.1.0", "1.2.0"), ("^0.1.0", "0.2.0")):
            with self.subTest(constraint=constraint):
                files = self.node_files()
                files["package.json"] = json.dumps({"dependencies": {"example": constraint}})
                lock = json.loads(files["package-lock.json"])
                lock["packages"][""]["dependencies"]["example"] = constraint
                lock["packages"]["node_modules/example"]["version"] = version
                files["package-lock.json"] = json.dumps(lock)
                _, result = self.invoke(files)
                self.assertTrue(self.area(result, "dependencies")["partial"])
                self.assertTrue(any(r["rule"] == "SC-NODE-LOCK-CONSISTENCY" for r in self.area(result, "dependencies")["breakdown"]))

    def test_duplicate_lock_keys_cannot_establish_supply_chain_controls(self):
        files = self.node_files()
        files["package-lock.json"] = files["package-lock.json"].replace('"version": "1.0.0"', '"version": "9.0.0", "version": "1.0.0"')
        _, result = self.invoke(files)
        self.assertTrue(self.area(result, "dependencies")["partial"])
        controls = result["architecture"]["supply_chain"][0]["controls"]
        self.assertNotEqual(next(c["status"] for c in controls if c["criterion"] == "node-artifact-integrity"), "supported")

    def test_install_evidence_must_apply_to_assessed_dependencies(self):
        for command in ("npm ci --prefix tooling", "npm ci --cwd tooling"):
            files = self.node_files()
            files[".github/workflows/build.yml"] = "jobs:\n  build:\n    steps:\n      - run: " + command + "\n"
            _, result = self.invoke(files)
            self.assertIsNone(self.area(result, "dependencies")["score"])
        files = self.node_files()
        files[".github/workflows/build.yml"] = "jobs:\n  build:\n    steps:\n      - if: false\n        run: npm ci\n"
        _, result = self.invoke(files)
        self.assertIsNone(self.area(result, "dependencies")["score"])
        files = {"requirements.txt": "example==1.0.0 --hash=sha256:" + "a" * 64 + "\n",
                 "Dockerfile": "FROM scratch\nRUN pip install --require-hashes -r docs/requirements.txt\n"}
        _, result = self.invoke(files)
        self.assertIsNone(self.area(result, "dependencies")["score"])

    def test_missing_or_short_python_hashes_do_not_receive_positive_score(self):
        for suffix in ("", " --hash=sha256:abc"):
            files = {"requirements.txt": "example==1.0.0" + suffix + "\n",
                     "Dockerfile": "FROM scratch\nRUN pip install --require-hashes -r requirements.txt\n"}
            _, result = self.invoke(files)
            self.assertTrue(self.area(result, "dependencies")["partial"])
            self.assertTrue(any("artifact integrity" in gap for gap in self.area(result, "dependencies")["gaps"]))

    def test_terraform_tags_examples_and_duplicate_flags_do_not_establish_controls(self):
        source = '''resource "aws_db_instance" "db" {
  tags = {
    encrypted = true
    publicly_accessible = false
    deletion_protection = true
  }
  description = "encrypted = true"
  storage_encrypted = true
  storage_encrypted = false
}
terraform {
  backend "s3" {
    key = "use_lockfile = true"
    use_lockfile = true
    use_lockfile = false
  }
}
'''
        _, result = self.invoke({"main.tf": source})
        profile = result["architecture"]["iac"]
        self.assertEqual(profile["resources"][0]["properties"], {"storage-encryption": "unresolved"})
        self.assertEqual(profile["state_backends"][0]["locking"], "not established")

    def test_terraform_json_extracts_only_direct_declared_properties(self):
        source = {"provider": {"aws": {"region": "eu-west-1"}},
                  "terraform": {"backend": {"s3": {"encrypt": True, "use_lockfile": True}}},
                  "resource": {"aws_db_instance": {"db": {"storage_encrypted": True, "tags": {"publicly_accessible": False}}}}}
        _, result = self.invoke({"main.tf.json": json.dumps(source)})
        profile = result["architecture"]["iac"]
        self.assertEqual(profile["providers"][0]["region"], "eu-west-1")
        self.assertEqual(profile["resources"][0]["properties"], {"storage-encryption": "enabled"})
        self.assertEqual(profile["state_backends"][0]["locking"], "declared")

    def test_terraform_trailing_list_comma_and_azure_location(self):
        _, result = self.invoke({"main.tf": '''resource "google_compute_firewall" "entry" {
  source_ranges = ["0.0.0.0/0",]
}
resource "azurerm_linux_web_app" "app" {
  location = "West Europe"
}
'''})
        rows = result["architecture"]["iac"]["resources"]
        self.assertIn("network-source", rows[0]["properties"])
        self.assertEqual(rows[1]["category"], "managed web application")
        self.assertEqual(rows[1]["properties"]["deployment-location"], "West Europe")


if __name__ == "__main__":
    unittest.main()
