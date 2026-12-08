"""REQ-26: supported architecture flows, controls, evidence and scope limits."""

import json
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).parent / "scripts"))
from score_boundaries import inspect, request_flows
from score_sources import Budget
from test_subscores import Invocation
import score


PRELUDE = """import { type Request } from 'express'
import { Sequelize } from 'sequelize'
const db = new Sequelize('sqlite::memory:')
"""


class ArchitectureBoundaryTests(Invocation, unittest.TestCase):
    def evidence(self, body, *, prelude=PRELUDE):
        text = prelude + "export function handler(req: Request) {\n" + body + "\n}\n"
        return inspect({"app.ts": {"text": text}}, Budget())

    def test_direct_request_interpolation_and_concatenation_establish_a_boundary_weakness(self):
        for query in ("`SELECT * FROM users WHERE id = '${req.params.id}'`", "'SELECT * FROM users WHERE id = ' + req.params.id"):
            with self.subTest(query=query):
                rows = self.evidence(f"db.query({query})")
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["status"], "violated")
                self.assertEqual(rows[0]["source"]["file"], "app.ts")
                self.assertEqual(rows[0]["database_declaration"]["file"], "app.ts")

    def test_one_unchanged_local_alias_is_followed(self):
        rows = self.evidence("const value = req.params.id\ndb.query(`SELECT * FROM users WHERE id = '${value}'`)")
        self.assertEqual(rows[0]["status"], "violated")

    def test_a_reassigned_alias_or_nested_shadow_never_establishes_a_flow(self):
        for body in (
            "let value = req.params.id\nvalue = 'fixed'\ndb.query(`SELECT ${value}`)",
            "items.map((req) => { db.query(`SELECT ${req.body.id}`) })",
            "items.map((req) => db.query(`SELECT ${req.body.id}`))",
            "items.map(req => db.query(`SELECT ${req.body.id}`))",
            "const db = unrelated\ndb.query(`SELECT ${req.body.id}`)",
        ):
            with self.subTest(body=body):
                self.assertFalse(self.evidence(body))

    def test_parameter_binding_establishes_one_control_without_manufacturing_a_complete_score(self):
        body = "db.query('SELECT * FROM users WHERE id = :id', { replacements: { id: req.params.id } })"
        self.assertEqual(self.evidence(body)[0]["status"], "satisfied")
        _, result = self.invoke({"app.ts": PRELUDE + "function handler(req: Request) { " + body + " }"})
        architecture = self.area(result, "architecture")
        self.assertIn("query-binding", architecture["controls"])
        # One control yields an indicative value only, never a complete one.
        self.assertEqual((architecture["score"], architecture["partial"]), (100, True))

    def test_pg_binding_with_import_and_request_aliases(self):
        source = "import { type Request as Incoming } from 'express'\nimport { Pool as Database } from 'pg'\nconst conn = new Database()\nfunction handler(input: Incoming) { conn.query('SELECT * FROM users WHERE id = $1', [input.params.id]) }"
        rows = inspect({"app.ts": {"text": source}}, Budget())
        self.assertEqual(rows[0]["status"], "satisfied")

    def test_unknown_protection_remains_reviewable_instead_of_becoming_a_weakness(self):
        for query in (
            "`SELECT * FROM users WHERE id = '${escapeSql(req.params.id)}'`",
            "sql`SELECT * FROM users WHERE id = ${req.params.id}`",
            "prepare(`SELECT ${req.params.id}`)",
            "buildQuery(req.params.id)",
        ):
            with self.subTest(query=query):
                rows = self.evidence(f"db.query({query})")
                self.assertEqual(rows[0]["status"], "unclear")

    def test_preceding_validation_and_rewritten_request_values_are_not_reported_as_confirmed_weaknesses(self):
        for prefix in (
            "if (!/^\\d+$/.test(req.params.id)) { throw new Error('invalid') }\n",
            "req.params.id = validate(req.params.id)\n",
        ):
            with self.subTest(prefix=prefix):
                rows = self.evidence(prefix + "db.query(`SELECT ${req.params.id}`)")
                self.assertEqual(rows[0]["status"], "unclear")

    def test_a_shadowed_driver_constructor_never_establishes_a_database(self):
        text = PRELUDE + "function handler(req: Request, Sequelize: unknown) { const other = new Sequelize(); other.query(`SELECT ${req.body.id}`) }"
        self.assertFalse(inspect({"app.ts": {"text": text}}, Budget()))

    def test_validation_of_a_local_request_alias_stays_reviewable(self):
        rows = self.evidence("const value = req.params.id\nif (!/^\\d+$/.test(value)) { throw new Error('invalid') }\ndb.query(`SELECT ${value}`)")
        self.assertEqual(rows[0]["status"], "unclear")

    def test_constants_comments_strings_and_unrelated_methods_add_no_architecture_credit(self):
        for body in (
            "db.query('SELECT 1')",
            "// db.query(`SELECT ${req.body.id}`)\ndb.query('SELECT 1')",
            "const example = 'db.query(`SELECT ${req.body.id}`)'",
            "other.query(`SELECT ${req.body.id}`)",
        ):
            with self.subTest(body=body):
                self.assertFalse(self.evidence(body))
        self.assertFalse(self.evidence("db.query(`SELECT ${req.body.id}`)", prelude="const db = unrelated\n"))

    def test_relative_database_export_is_resolved_from_selected_sources_only(self):
        files = {
            "routes/app.ts": {"text": "import { type Request } from 'express'\nimport * as models from '../models'\nfunction handler(req: Request) { models.db.query(`SELECT ${req.body.id}`) }"},
            "models/index.ts": {"text": "import { Sequelize } from 'sequelize'\nexport const db = new Sequelize('sqlite::memory:')"},
        }
        self.assertEqual(inspect(files, Budget())[0]["status"], "violated")
        self.assertFalse(inspect({"routes/app.ts": files["routes/app.ts"]}, Budget()))
        files["models/index.ts"]["fragment"] = True
        self.assertFalse(inspect(files, Budget()))

    def test_exported_factory_and_typed_setter_preserve_a_recognized_database(self):
        files = {
            "app.ts": {"text": "import { type Request } from 'express'\nimport { db } from './database'\nfunction handler(req: Request) { db.query(`SELECT ${req.body.id}`) }"},
            "database.ts": {"text": "import { Sequelize } from 'sequelize'\nlet db = create()\nfunction create() { return new Sequelize('sqlite::memory:') }\nfunction set(value: Sequelize) { db = value }\nexport { db, set }"},
        }
        self.assertEqual(inspect(files, Budget())[0]["status"], "violated")
        files["database.ts"]["text"] = files["database.ts"]["text"].replace("value: Sequelize", "value: unknown")
        self.assertFalse(inspect(files, Budget()))

    def test_architecture_score_is_negative_and_the_underlying_query_is_counted_once(self):
        source = PRELUDE + "function handler(req: Request) { db.query(`SELECT ${req.body.id}`) }"
        status, result = self.invoke({"app.ts": source})
        self.assertEqual(status, 2)
        architecture = self.area(result, "architecture")
        self.assertEqual(architecture["score"], 69)
        self.assertEqual(architecture["independent_weaknesses"], 1)
        self.assertEqual(set(architecture["breakdown"][0]["rules"]), {"JS-SQL", "DESIGN-DATA-BOUNDARY"})
        self.assertEqual(sum(len(row["breakdown"]) for row in result["subscores"]), 1)
        self.assertTrue(architecture["limitations"])
        self.assertIn("HTTP request data", score.render(result, details=True))

    def test_custom_check_selection_does_not_run_supplemental_boundary_checks(self):
        _, result = self.invoke({"app.ts": PRELUDE + "function handler(req: Request) { db.query(`SELECT ${req.body.id}`) }"}, "--checks", "JS-SQL")
        self.assertEqual(result["boundary_evidence"], [])
        self.assertIsNone(self.area(result, "architecture")["score"])

    def test_repeated_independent_flows_and_complete_positive_controls(self):
        source = PRELUDE + "function handler(req: Request) {\n" + "db.query(`SELECT ${req.body.id}`)\n" * 2 + "}"
        _, result = self.invoke({"app.ts": source})
        self.assertEqual(self.area(result, "architecture")["score"], 63)
        self.assertIn("SQL in 1 recognized handler.", score.render(result, details=True))
        pod = {"apiVersion": "v1", "kind": "Pod", "spec": {"containers": [{"securityContext": {
            "privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True,
            "capabilities": {"drop": ["ALL"]},
        }}]}}
        _, result = self.invoke({"pod.json": json.dumps(pod)})
        self.assertEqual(self.area(result, "architecture")["score"], 100)
        self.assertTrue(result["overall"]["partial"])  # other areas lack evidence
        guarded_source = PRELUDE + "function handler(req: Request) { db.query(buildQuery(req.body.id)) }"
        _, result = self.invoke({"pod.json": json.dumps(pod), "app.ts": guarded_source})
        architecture = self.area(result, "architecture")
        self.assertEqual((architecture["score"], architecture["partial"]), (100, True))
        self.assertIn("query-binding: request-to-database flow requires review", architecture["gaps"])

    def test_handler_breadth_survives_saturation_and_same_line_declarations(self):
        handler = "function h%d(req: Request) { db.query('SELECT ' + req.params.id) }"
        source = PRELUDE + "\n".join(handler % i for i in range(28)) + "\n" + handler % 28 + " " + handler % 29
        _, result = self.invoke({"app.ts": source})
        self.assertEqual(self.area(result, "architecture")["score"], 50)
        self.assertIn("SQL in 30 recognized handlers.", score.render(result, details=True))

    def test_unbalanced_input_and_patch_fragments_do_not_establish_protection(self):
        text = PRELUDE + "function handler(req: Request) { db.query('SELECT 1', [req.body.id]) }"
        for source in ({"text": text[:-1]}, {"text": text, "fragment": True}):
            self.assertFalse(inspect({"app.ts": source}, Budget()))

    def test_source_literals_and_request_values_do_not_reach_boundary_evidence(self):
        marker = "SYNTHETIC_PRIVATE_VALUE"
        prelude = PRELUDE.replace("sqlite::memory:", marker)
        rows = self.evidence(f"db.query(`SELECT '{marker}' WHERE id = '${{req.params.id}}'`)", prelude=prelude)
        self.assertTrue(rows)
        self.assertNotIn(marker, json.dumps(rows))

    def test_host_network_and_unreviewed_host_mounts_cannot_receive_positive_isolation_scores(self):
        context = {"privileged": False, "allowPrivilegeEscalation": False, "runAsNonRoot": True,
                   "capabilities": {"drop": ["ALL"]}}
        for spec, expected in (
            ({"hostNetwork": True, "containers": [{"securityContext": context}]}, 69),
            ({"volumes": [{"name": "host", "hostPath": {"path": "/etc"}}],
              "containers": [{"securityContext": context, "volumeMounts": [{"name": "host", "mountPath": "/config"}]}]}, None),
        ):
            with self.subTest(spec=spec):
                pod = {"apiVersion": "v1", "kind": "Pod", "spec": spec}
                _, result = self.invoke({"pod.json": json.dumps(pod)})
                self.assertEqual(self.area(result, "architecture")["score"], expected)



JAVA = "src/main/java/app/C.java"
GO = "internal/app/h.go"


def spring(body, parameter="@RequestParam String id"):
    return f'@RestController\nclass C {{\n  @GetMapping("/x")\n  List<Item> get({parameter}) {{\n{body}\n  }}\n}}\n'


class JvmGoBoundaryTests(Invocation, unittest.TestCase):
    """Same-method request flows into SQL text or commands in Java, Kotlin and Go."""

    def flows(self, path, text):
        rows, commands = request_flows({path: {"text": text}}, Budget())
        return [row["status"] for row in rows], sorted(line for _, line in commands)

    def test_request_text_in_sql_is_a_boundary_weakness(self):
        for label, path, text in (
            ("concatenation", JAVA, spring('    return jdbc.query("SELECT * FROM t WHERE id = \'" + id + "\'", mapper);')),
            ("local SQL text", JAVA, spring('    String sql = "SELECT * FROM t WHERE id = " + id;\n    return jdbcTemplate.queryForList(sql);')),
            ("String.format", JAVA, spring('    return em.createNativeQuery(String.format("SELECT * FROM t WHERE n = \'%s\'", id)).getResultList();')),
            ("presence check only", JAVA, spring('    if (id == null || id.isEmpty()) return List.of();\n    return jdbc.query("SELECT * FROM t WHERE id = " + id, mapper);')),
            ("servlet request", JAVA, 'class S extends HttpServlet {\n  void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {\n'
                                      '    String name = req.getParameter("name");\n    stmt.executeQuery("SELECT * FROM u WHERE n = \'" + name + "\'");\n  }\n}\n'),
            ("Kotlin template", "src/main/kotlin/app/C.kt", '@RestController\nclass C(val jdbc: JdbcTemplate) {\n  @GetMapping("/x")\n'
                                '  fun get(@RequestParam name: String): List<Item> {\n    return jdbc.query("SELECT * FROM t WHERE n = \'$name\'", mapper)\n  }\n}\n'),
            ("net/http alias", GO, 'package app\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get("id")\n\tdb.Query("SELECT * FROM t WHERE id = " + id)\n}\n'),
            ("gin Sprintf", GO, 'package app\n\nfunc routes() {\n\tr.GET("/x", func(c *gin.Context) {\n\t\tdb.Exec(fmt.Sprintf("DELETE FROM t WHERE n = \'%s\'", c.Param("n")))\n\t})\n}\n'),
        ):
            with self.subTest(label):
                self.assertEqual(self.flows(path, text), (["violated"], []))

    def test_separately_bound_request_values_are_a_control(self):
        for label, path, text in (
            ("JdbcTemplate arguments", JAVA, spring('    return jdbcTemplate.query("SELECT * FROM t WHERE id = ?", mapper, id);')),
            ("PreparedStatement", JAVA, spring('    PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE id = ?");\n    ps.setString(1, id);\n    return null;')),
            ("Go placeholder", GO, 'package app\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tdb.QueryRow("SELECT * FROM t WHERE id = $1", r.URL.Query().Get("id"))\n}\n'),
        ):
            with self.subTest(label):
                self.assertEqual(self.flows(path, text), (["satisfied"], []))

    def test_validation_transformation_or_reassignment_needs_review(self):
        for label, body, parameter in (
            ("allow-list guard", '    if (!ALLOWED.contains(id)) throw new X();\n    return jdbc.query("SELECT * FROM t ORDER BY " + id, mapper);', None),
            ("bean validation", '    return jdbc.query("SELECT * FROM t WHERE id = " + id, mapper);', '@RequestParam @Pattern(regexp = "[a-z]+") String id'),
            ("helper call", '    return jdbc.query("SELECT * FROM t WHERE id = " + clean(id), mapper);', None),
            ("reassigned", '    id = id.trim();\n    return jdbc.query("SELECT * FROM t WHERE id = " + id, mapper);', None),
        ):
            with self.subTest(label):
                text = spring(body, parameter) if parameter else spring(body)
                self.assertEqual(self.flows(JAVA, text), (["unclear"], []))

    def test_non_text_parameters_and_other_methods_establish_no_flow(self):
        for label, path, text in (
            ("numeric parameter", JAVA, spring('    return jdbc.query("SELECT * FROM t WHERE id = " + id, mapper);', "@PathVariable Long id")),
            ("no request source", JAVA, 'class D { List<X> f(String id) { return jdbc.query("SELECT * FROM t WHERE id = " + id, m); } }\n'),
            ("converted in Go", GO, 'package app\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tn, _ := strconv.Atoi(r.FormValue("n"))\n'
                                    '\tdb.Query("SELECT * FROM t LIMIT " + strconv.Itoa(n))\n}\n'),
        ):
            with self.subTest(label):
                self.assertEqual(self.flows(path, text), ([], []))

    def test_request_text_in_commands_is_recognized(self):
        for label, path, text, line in (
            ("Runtime.exec", JAVA, spring('    Runtime.getRuntime().exec("ping -c 1 " + id);\n    return null;'), 5),
            ("shell vector", JAVA, spring('    new ProcessBuilder("sh", "-c", "ping " + id).start();\n    return null;'), 5),
            ("Go shell", GO, 'package app\n\nimport "os/exec"\n\nfunc h(c *gin.Context) {\n\texec.Command("sh", "-c", "ping " + c.Query("host")).Run()\n}\n', 6),
        ):
            with self.subTest(label):
                self.assertEqual(self.flows(path, text), ([], [line]))

    def test_boundary_weakness_owns_the_generic_sql_hint_and_commands_are_scored(self):
        body = '    Runtime.getRuntime().exec("ping -c 1 " + id);\n    return jdbc.query("SELECT * FROM t WHERE id = " + id, mapper);'
        _, result = self.invoke({JAVA: spring(body)})
        architecture, data = self.area(result, "architecture"), self.area(result, "data")
        self.assertEqual([row["rules"] for row in architecture["breakdown"]], [["DESIGN-DATA-BOUNDARY", "JVM-SQL"]])
        self.assertEqual((architecture["score"], architecture["partial"]), (69, False))
        self.assertEqual([(row["rules"], row.get("review")) for row in data["breakdown"]], [(["JVM-EXEC"], None)])
        self.assertEqual((data["score"], data["partial"]), (69, False))
        self.assertEqual(result["review_hints"], [])
        self.assertEqual(score.render(result), "69/100 (Needs improvement)")

    def test_unresolved_flow_keeps_the_review_hint(self):
        body = '    return jdbc.query("SELECT * FROM t WHERE id = " + clean(id), mapper);'
        _, result = self.invoke({JAVA: spring(body)})
        self.assertIn("query-binding: request-to-database flow requires review", self.area(result, "architecture")["gaps"])
        self.assertEqual([row.get("review") for row in self.area(result, "data")["breakdown"]], [True])

    def test_crafted_java_and_go_bodies_finish_quickly(self):
        size = 256 * 1024

        def fill(unit):
            return (unit * (size // len(unit) + 1))[:size]

        def nest(opening, closing):
            count = size // (len(opening) + len(closing))
            return opening * count + closing * count

        head = "class C { List<X> f(@RequestParam String a) {\n"
        cases = [
            (JAVA, head + fill('if (a != b) {}\njdbc.query("x" + a, m);\n') + "}}\n"),
            (JAVA, head + "".join(f'String s{i} = "x" + a;\njdbc.query(s{i}, m);\n' for i in range(size // 40)) + "}}\n"),
            (JAVA, "class C {\n" + fill('X f(@RequestParam String a) { jdbc.query("x" + a, m); }\n') + "}\n"),
            (JAVA, nest("X f(@RequestParam String a) { ", "} ")),
            (JAVA, head + "jdbc.query(" + nest('("x" + ', ")") + ", m);\n}}\n"),
            (JAVA, head + fill("ps.setString(1, a);\n") + 'conn.prepareStatement("x");\n}}\n'),
            (GO, "package app\nfunc h(c *gin.Context) {\n" + fill('if a == "" {}\ndb.Query("x" + c.Query("a"))\n') + "}\n"),
            (GO, "package app\n" + nest("func(c *gin.Context) { ", "} ")),
        ]
        for path, text in cases:
            with self.subTest(prefix=text[:40]):
                started = time.monotonic()
                request_flows({path: {"text": text}}, Budget())
                self.assertLess(time.monotonic() - started, 3)


if __name__ == "__main__":
    unittest.main()
