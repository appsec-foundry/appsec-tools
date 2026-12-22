"""Java, Kotlin, Spring Boot and Go support, and the partial overall score."""

import json
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).parent / "scripts"))
import score
from score_languages import brace_code, observations
from score_overview import route_counts
from score_reporting import origin
from test_subscores import Invocation


def rows(kind, path, text):
    code = brace_code(text, Path(path).suffix) if Path(path).suffix in {".java", ".kt", ".go"} else text
    return observations({"kind": kind}, path, text, code)


def statuses(kind, path, text):
    return [row[1] for row in rows(kind, path, text)]


JAVA = "src/main/java/app/A.java"
KOTLIN = "src/main/kotlin/app/A.kt"
GO = "internal/app/a.go"


class LexerTests(unittest.TestCase):
    def test_comments_and_literal_contents_are_masked_with_offsets_kept(self):
        text = 'a(); // eval(x)\n/* exec(y) */ b("exec(z)");\n'
        code = brace_code(text, ".java")
        self.assertEqual(len(code), len(text))
        self.assertEqual(code.count("\n"), text.count("\n"))
        self.assertNotIn("eval", code)
        self.assertNotIn("exec", code)
        self.assertIn('b("', code)

    def test_kotlin_templates_keep_their_marker_and_expression_code(self):
        code = brace_code('val q = "SELECT $name ${run(x)}"\n', ".kt")
        self.assertIn("$", code)
        self.assertIn("run(x)", code)
        self.assertNotIn("SELECT", code)
        self.assertNotIn("name", code)

    def test_text_blocks_raw_strings_and_nested_comments(self):
        self.assertNotIn("DROP", brace_code('String s = """\n  DROP TABLE x\n  """;\n', ".java"))
        self.assertNotIn("DROP", brace_code("q := `DROP\nTABLE`\n", ".go"))
        self.assertNotIn("exec", brace_code("/* a /* exec() */ b */ c()\n", ".kt"))

    def test_unterminated_literals_fail_closed(self):
        for text, suffix in (('a("x\n");', ".java"), ("/* open", ".go"), ('val a = "${x', ".kt")):
            with self.subTest(text=text), self.assertRaises(SyntaxError):
                brace_code(text, suffix)


class JavaDetectorTests(unittest.TestCase):
    def test_sql_follows_wrapped_assignments_and_constants(self):
        built = 'class R {\n  void f(String u) {\n    String sql =\n        "SELECT * FROM t WHERE u = \'"\n            + u + "\'";\n    jdbcTemplate.query(sql, m);\n  }\n}\n'
        self.assertEqual(statuses("jvm-sql", JAVA, built), ["violated"])
        constant = 'class R {\n  static final String SQL = "SELECT * FROM t WHERE id = ?";\n  void f() { jdbcTemplate.query(SQL, m, 1); }\n}\n'
        self.assertEqual(statuses("jvm-sql", JAVA, constant), ["satisfied"])
        builder = 'class R {\n  void f(String u) {\n    StringBuilder sb = new StringBuilder("SELECT 1 ");\n    sb.append(u);\n    em.createNativeQuery(sb.toString());\n  }\n}\n'
        self.assertEqual(statuses("jvm-sql", JAVA, builder), ["violated"])

    def test_sql_ignores_comments_strings_criteria_objects_and_test_matchers(self):
        for text in (
            'class R { // em.createQuery("a" + b)\n}\n',
            'class R { String s = "em.createQuery(a + b)"; }\n',
            "class R {\n  void f() {\n    CriteriaQuery<Car> cq = cb.createQuery(Car.class);\n    em.createQuery(cq);\n  }\n}\n",
            "class T {\n  void t() { when(jdbcTemplate.query(anyString(), any(RowMapper.class))).thenReturn(x); }\n}\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(statuses("jvm-sql", JAVA, text), [])

    def test_java_methods_resolve_a_reused_name_separately(self):
        text = (
            "class R {\n"
            "  public void a(long id) {\n    String sql = \"SELECT * FROM t WHERE id = ?\";\n    jdbcTemplate.queryForList(sql, id);\n  }\n"
            "  public void b(String n) {\n    String sql = \"SELECT * FROM t WHERE n = '\" + n + \"'\";\n    jdbcTemplate.queryForList(sql);\n  }\n}\n"
        )
        self.assertEqual(statuses("jvm-sql", JAVA, text), ["satisfied", "violated"])

    def test_kotlin_template_sql_and_spring_data_repository(self):
        self.assertEqual(statuses("jvm-sql", KOTLIN, 'fun f(n: String) = jdbcTemplate.queryForList("SELECT ${n}")\n'), ["violated"])
        self.assertEqual(statuses("jvm-sql", KOTLIN, "interface Users : JpaRepository<User, Long>\n"), ["satisfied"])

    def test_mybatis_annotations_and_mapper_xml(self):
        self.assertEqual(statuses("jvm-sql", JAVA, 'interface M {\n  @Select("SELECT * FROM t ORDER BY ${c}")\n  List<T> f(String c);\n}\n'), ["violated"])
        self.assertEqual(statuses("jvm-sql", JAVA, 'interface M {\n  @Select("SELECT * FROM t WHERE id = #{id}")\n  T f(long id);\n}\n'), ["satisfied"])
        xml = '<mapper>\n<!-- ${ignored} -->\n<select id="a">SELECT * FROM t WHERE id = #{id}</select>\n</mapper>\n'
        self.assertEqual(statuses("jvm-sql", "src/main/resources/mapper/A.xml", xml), ["satisfied"])

    def test_command_execution_through_a_shell_vector(self):
        text = 'class C { void f(String n) throws Exception { Runtime.getRuntime().exec(new String[]{"sh", "-c", "echo " + n}); } }\n'
        self.assertEqual(statuses("jvm-exec", JAVA, text), ["violated"])
        kotlin = 'fun f(n: String) = ProcessBuilder(listOf("git", "log", n)).start()\n'
        self.assertEqual(statuses("jvm-exec", KOTLIN, kotlin), ["satisfied"])

    def test_spring_csrf_stateless_apis_and_import_lines(self):
        stateless = "class S { void c(HttpSecurity h) { h.csrf(c -> c.disable()).sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS)); } }\n"
        self.assertEqual(statuses("spring-csrf", JAVA, stateless), [])
        self.assertEqual(statuses("spring-csrf", KOTLIN, "fun c(h: HttpSecurity) = h {\n  csrf { disable() }\n}\n"), ["violated"])
        self.assertEqual(statuses("spring-password", JAVA, "import org.springframework.security.crypto.password.NoOpPasswordEncoder;\n"), [])

    def test_spring_cors_needs_credentials_and_ignores_startup_rejected_wildcards(self):
        rejected = 'class C { void a(CorsRegistry r) { r.addMapping("/**").allowedOrigins("*").allowCredentials(true); } }\n'
        self.assertEqual(statuses("spring-cors", JAVA, rejected), [])
        annotation = '@CrossOrigin(originPatterns = "*", allowCredentials = "true")\nclass C {}\n'
        self.assertEqual(statuses("spring-cors", JAVA, annotation), ["violated"])

    def test_spring_authorization_defaults(self):
        kotlin_ok = "fun c(h: HttpSecurity) = h {\n  authorizeHttpRequests {\n    authorize(anyRequest, authenticated)\n  }\n}\n"
        self.assertEqual(statuses("spring-authz", KOTLIN, kotlin_ok), ["satisfied"])
        commented = 'class S { // http.authorizeHttpRequests(a -> a.anyRequest().permitAll())\n}\n'
        self.assertEqual(statuses("spring-authz", JAVA, commented), [])

    def test_jwt_creation_with_none_is_not_acceptance(self):
        creation = 'class T { String t() { return JWT.create().withSubject("a").sign(Algorithm.none()); } }\n'
        self.assertEqual(statuses("jvm-jwt", JAVA, creation), [])
        acceptance = 'class V { void v(String t) { JWT.require(Algorithm.none()).build().verify(t); } }\n'
        self.assertIn("violated", statuses("jvm-jwt", JAVA, acceptance))

    def test_tls_trust_all_and_hostname_verifiers(self):
        java = "class V { public boolean verify(String h, SSLSession s) { return true; } }\n"
        self.assertEqual(statuses("jvm-tls", JAVA, java), ["violated"])
        kotlin = "val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()\n"
        self.assertEqual(statuses("jvm-tls", KOTLIN, kotlin), ["violated"])

    def test_spring_exposure_settings(self):
        path = "src/main/resources/application.yml"
        quoted = 'management:\n  endpoints:\n    web:\n      exposure:\n        include: "*"\n'
        self.assertEqual(statuses("spring-exposure", path, quoted), ["violated"])
        separate = quoted + "  server:\n    port: 9001\n"
        self.assertEqual(statuses("spring-exposure", path, separate), ["unclear"])
        properties = "spring.h2.console.settings.web-allow-others=true\nserver.error.include-stacktrace=never\n"
        self.assertEqual(statuses("spring-exposure", "src/main/resources/application-dev.properties", properties), ["violated"])

    def test_thymeleaf_escaping(self):
        path = "src/main/resources/templates/a.html"
        self.assertEqual(statuses("spring-template", path, "<p>[(${x})]</p>\n<p>[[${y}]]</p>\n"), ["violated", "satisfied"])
        self.assertEqual(statuses("spring-template", path, '<!-- <p th:utext="${x}"></p> -->\n'), [])


class GoDetectorTests(unittest.TestCase):
    def test_sql_receivers_and_constructed_variables(self):
        gin = 'package a\n\nfunc h(c *gin.Context) {\n\ttag := c.Query("tag")\n\t_ = tag\n}\n'
        self.assertEqual(statuses("go-sql", GO, gin), [])
        built = 'package a\n\nimport "fmt"\n\nfunc f(n string) {\n\tq := fmt.Sprintf("SELECT * FROM t WHERE n = \'%s\'", n)\n\tdb.QueryContext(ctx, q)\n}\n'
        self.assertEqual(statuses("go-sql", GO, built), ["violated"])
        prepared = "package a\n\nfunc f(id int) {\n\tstmt.Exec(id)\n}\n"
        self.assertEqual(statuses("go-sql", GO, prepared), [])

    def test_a_reused_name_is_resolved_within_its_own_function(self):
        text = (
            "package a\n\n"
            "func (s *S) Touch(id int64) {\n\tquery := `UPDATE users SET seen=now() WHERE id=$1`\n\ts.db.Exec(query, id)\n}\n\n"
            "func (s *S) Exists(field string) {\n\tquery := `SELECT true FROM users WHERE ` + field + `=$1`\n\ts.db.QueryRow(query, 1)\n}\n"
        )
        self.assertEqual(statuses("go-sql", GO, text), ["satisfied", "violated"])

    def test_exec_aliases_and_variadic_shell_arguments(self):
        text = 'package a\n\nimport osexec "os/exec"\n\nfunc f(args []string) {\n\tosexec.Command("git", args...)\n}\n'
        self.assertEqual(statuses("go-exec", GO, text), ["satisfied"])
        shell = 'package a\n\nimport "os/exec"\n\nfunc f(c string) {\n\texec.CommandContext(ctx, "bash", "-c", c)\n}\n'
        self.assertEqual(statuses("go-exec", GO, shell), ["violated"])
        variadic = 'package a\n\nimport "os/exec"\n\nfunc f(args []string) {\n\texec.Command("sh", "-c", args...)\n}\n'
        self.assertEqual(statuses("go-exec", GO, variadic), ["violated"])

    def test_random_uses_import_aliases(self):
        text = 'package a\n\nimport (\n\tmrand "math/rand"\n\t"crypto/rand"\n)\n\nfunc f() {\n\tapiKey := mrand.Int63()\n\tnonce := make([]byte, 8)\n\trand.Read(nonce)\n}\n'
        self.assertEqual(rows("go-random", GO, text), [(9, "violated"), (11, "satisfied")])

    def test_jwt_acceptance_only(self):
        creation = 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc t() {\n\tjwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{})\n}\n'
        self.assertEqual(statuses("go-jwt", GO, creation), [])
        keyfunc = 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc k(t *jwt.Token) (any, error) {\n\treturn jwt.UnsafeAllowNoneSignatureType, nil\n}\n'
        self.assertEqual(statuses("go-jwt", GO, keyfunc), ["violated"])

    def test_pprof_in_import_block_and_reflected_cors(self):
        self.assertEqual(statuses("go-pprof", GO, 'package a\n\nimport (\n\t"fmt"\n\t_ "net/http/pprof"\n)\n'), ["violated"])
        cors = 'package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}\n'
        self.assertEqual(statuses("go-cors", GO, cors), ["violated"])


class BoundedWorkTests(unittest.TestCase):
    """Scanned files are untrusted; crafted repetition must not make a file quadratic."""

    SIZE = 256 * 1024

    def fill(self, unit):
        return (unit * (self.SIZE // len(unit) + 1))[: self.SIZE]

    def nest(self, opening, closing):
        count = self.SIZE // (len(opening) + len(closing))
        return opening * count + closing * count

    def test_crafted_java_and_go_files_finish_quickly(self):
        names = "".join(f"stmt.executeQuery(q{i});\n" for i in range(self.SIZE // 24))
        cases = [
            (JAVA, "jvm-sql", self.nest("stmt.executeQuery(", ")")),
            (JAVA, "jvm-sql", self.fill('stmt.executeQuery("x" + ')),
            (JAVA, "jvm-sql", names),
            (JAVA, "jvm-sql", self.fill("stmt.executeQuery(q); q = a;\n")),
            (JAVA, "jvm-sql", "String q = a +" + "\n" * self.SIZE + "b;"),
            (JAVA, "jvm-exec", self.nest("Runtime.getRuntime().exec(new String[]{", "})")),
            (GO, "go-sql", self.nest("db.Query(", ")")),
            (GO, "go-sql", self.fill('db.Query(fmt.Sprintf("%s", ')),
            ("src/main/resources/templates/a.html", "spring-template", self.fill("<!--")),
        ]
        for path, kind, text in cases:
            with self.subTest(kind=kind, prefix=text[:30]):
                started = time.monotonic()
                rows(kind, path, text)
                self.assertLess(time.monotonic() - started, 3)

    def test_spring_route_counting_stays_linear(self):
        class Budget:
            def check(self):
                pass

        for text in (self.fill("@GetMapping\n"), self.fill("@GetMapping("), self.nest("@GetMapping(", ")"),
                     self.fill("@FeignClient\n"), self.fill("@FeignClient x "), self.fill("@FeignClient("),
                     self.fill("@FeignClient interface A { @GetMapping void a(); }\n"),
                     self.nest("@FeignClient interface A {", "}"),
                     "@RequestMapping(" + self.fill("method = ") + ")"):
            with self.subTest(prefix=text[:20]):
                started = time.monotonic()
                route_counts(JAVA, text, Budget())
                self.assertLess(time.monotonic() - started, 3)

    def test_exhausted_work_allowance_leaves_the_rule_unclear(self):
        self.assertIn("unclear", statuses("jvm-sql", JAVA, self.nest("stmt.executeQuery(", ")")))
        ordinary = 'class A { void f(String n) { stmt.executeQuery("SELECT 1"); } }\n' * 2000
        self.assertEqual(set(statuses("jvm-sql", JAVA, ordinary)), {"satisfied"})


class IntegrationTests(Invocation, unittest.TestCase):
    def test_java_kotlin_and_go_are_read_and_no_longer_gate_the_application_areas(self):
        files = {
            "src/main/java/app/A.java": "class A {}\n",
            "src/main/kotlin/app/B.kt": "class B\n",
            "cmd/c.go": "package main\n",
            "scripts/build.sh": "echo build\n",
        }
        _, result = self.invoke(files)
        self.assertFalse(any(row["rule"] == "SOURCE-COVERAGE" for row in result["checks"]))
        self.assertTrue(any(row["rule"] == "JVM-SQL" and row["file"].endswith("A.java") for row in result["checks"]))

    def test_other_languages_still_gate_and_details_name_them(self):
        _, result = self.invoke({"app.rb": "puts 1\n", "lib/x.groovy": "println 1\n"}, "--details")
        gated = sorted(row["file"] for row in result["checks"] if row["rule"] == "SOURCE-COVERAGE")
        self.assertEqual(gated, ["app.rb", "lib/x.groovy"])
        self.assertIn("Application source coverage is unresolved", self.area(result, "data")["gaps"])
        details = " ".join(score.render(result, details=True).split())
        self.assertIn("2 source files in languages without rules were not analyzed", details)
        self.assertIn("Ruby 1", details)
        _, single = self.invoke({"app.rb": "puts 1\n"}, "--details")
        self.assertIn("1 source file in languages without rules was not analyzed",
                      " ".join(score.render(single, details=True).split()))

    def test_weakness_driven_partial_overall_score(self):
        files = {"src/main/resources/application.properties": "management.endpoints.web.exposure.include=*\n"}
        _, result = self.invoke(files)
        self.assertTrue(result["overall"]["partial"])
        self.assertEqual(self.area(result, "deployment")["score"], 92)
        self.assertTrue(self.area(result, "deployment")["partial"])
        self.assertEqual(score.render(result), "92/100 (Very good) · 1 of 5 areas rated")
        self.assertIn("1 of 5 areas rated", result["overall"]["reason"])

    def test_spring_security_misconfiguration_rates_identity(self):
        config = (
            "class S {\n  SecurityFilterChain c(HttpSecurity h) throws Exception {\n"
            "    return h.csrf(AbstractHttpConfigurer::disable)\n"
            "        .authorizeHttpRequests(a -> a.anyRequest().permitAll()).formLogin(Customizer.withDefaults()).build();\n  }\n}\n"
        )
        _, result = self.invoke({"src/main/java/app/S.java": config})
        identity = self.area(result, "identity")
        self.assertEqual(identity["score"], 84)
        self.assertEqual({row["rule"] for row in identity["breakdown"]}, {"SPRING-AUTHZ", "SPRING-CSRF"})
        self.assertEqual(score.render(result), "84/100 (Good) · 1 of 5 areas rated")

    def test_literal_values_never_enter_the_result(self):
        marker = "SYNTHETIC_PRIVATE_VALUE"
        text = f'class R {{ void f(String u) {{ em.createQuery("SELECT {marker} FROM t WHERE u = " + u); }} }}\n'
        _, result = self.invoke({"src/main/java/app/R.java": text})
        self.assertTrue(any(f["rule"] == "JVM-SQL" for f in result["findings"]))
        self.assertNotIn(marker, json.dumps(result))

    def test_unreadable_source_leaves_checks_unresolved(self):
        _, result = self.invoke({"src/main/java/app/Broken.java": 'class A { String s = "open\n; }\n'})
        row = next(r for r in result["checks"] if r["rule"] == "JVM-SQL")
        self.assertEqual(row["status"], "unclear")
        self.assertIn("lexer limitation", row["error"])

    def test_routes_and_profile_for_spring_and_go(self):
        files = {
            "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
                       "<artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>\n",
            "src/main/java/app/C.java": '@RestController\n@RequestMapping("/api/items")\nclass C {\n  @GetMapping("/{id}")\n  Item get() { return null; }\n'
                                        '  @RequestMapping(value = "/x", method = {RequestMethod.POST, RequestMethod.PUT})\n  void x() {}\n}\n',
            "go.mod": "module example.com/a\n\nrequire github.com/gin-gonic/gin v1.10.0\n",
            "main.go": 'package main\n\nfunc main() {\n\thttp.HandleFunc("GET /health", h)\n\tr.POST("/api/users", u)\n}\n',
        }
        _, result = self.invoke(files, "--details")
        routes = result["overview"]["routes"]
        self.assertEqual(routes["total"], 4)
        self.assertEqual(routes["by_type"], {"GET": 2, "POST": 2, "PUT": 1})
        self.assertIn("Gin", result["overview"]["frameworks"])
        self.assertEqual([r["technology"] for r in result["architecture"]["persistence"]],
                         ["org.springframework.boot:spring-boot-starter-data-jpa"])


    def test_fully_qualified_spring_mappings_are_routes(self):
        code = ('@RestController class C { @org.springframework.web.bind.annotation.GetMapping("/x") Item x() { return null; } '
                '@com.example.GetMapping("/y") Item y() { return null; } }\n')
        _, result = self.invoke({"src/main/java/a/C.java": code}, "--details")
        self.assertEqual(result["overview"]["routes"]["by_type"], {"GET": 1})

    def route_types(self, path, code):
        _, result = self.invoke({path: code}, "--details")
        return result["overview"]["routes"]["by_type"]

    def test_feign_client_mappings_are_not_routes(self):
        java = "src/main/java/a/C.java"
        client = ('@FeignClient(name = "stock", url = "${stock.url}")\n@RequestMapping("/api")\npublic interface Stock extends Base {\n'
                  '  @GetMapping("/a") String a();\n  @PostMapping("/b") String b();\n}\n')
        controller = '@RestController class C { @PutMapping("/c") void c() {} }\n'
        self.assertEqual(self.route_types(java, client), {})
        self.assertEqual(self.route_types(java, client + controller), {"PUT": 1})
        self.assertEqual(self.route_types(java, controller + client), {"PUT": 1})
        nested = ('@RestController class C { @FeignClient("x") interface X { @GetMapping("/a") String a(); }\n'
                  '  @PutMapping("/c") void c() {} }\n')
        self.assertEqual(self.route_types(java, nested), {"PUT": 1})
        qualified = '@org.springframework.cloud.openfeign.FeignClient("x") interface X { @GetMapping("/a") String a(); }\n'
        self.assertEqual(self.route_types(java, qualified), {})
        enabled = '@EnableFeignClients @RestController class C { @GetMapping("/a") String a() { return ""; } }\n'
        self.assertEqual(self.route_types(java, enabled), {"GET": 1})
        bodiless = ('@FeignClient("x") interface X : Base\n\n'
                    '@RestController class C { @GetMapping("/a") fun a() = "" }\n')
        self.assertEqual(self.route_types("src/main/kotlin/a/C.kt", bodiless), {"GET": 1})

    def test_request_mapping_methods_may_be_statically_imported(self):
        java, kotlin = "src/main/java/a/C.java", "src/main/kotlin/a/C.kt"
        for path, arguments, expected in (
            (java, 'value = "/x", method = PUT', {"PUT": 1}),
            (java, 'method = {GET, RequestMethod.POST}, path = "/x"', {"GET": 1, "POST": 1}),
            (java, 'method = org.springframework.web.bind.annotation.RequestMethod.DELETE', {"DELETE": 1}),
            (java, 'path = GET, params = "method = PUT"', {"ALL": 1}),
            (kotlin, 'path = ["/x"], method = [PATCH]', {"PATCH": 1}),
            (kotlin, 'method = arrayOf(GET, PUT)', {"GET": 1, "PUT": 1}),
        ):
            with self.subTest(arguments=arguments):
                body = "void x() {}" if path == java else "fun x() {}"
                self.assertEqual(self.route_types(path, f"@Controller class C {{ @RequestMapping({arguments}) {body} }}\n"), expected)


class OriginTests(unittest.TestCase):
    def test_package_directories_below_src_main_do_not_change_the_role(self):
        self.assertEqual(origin("src/main/java/org/example/samples/App.java"), "source")
        self.assertEqual(origin("src/main/java/org/example/test/App.java"), "source")
        self.assertEqual(origin("src/test/java/org/example/AppTest.java"), "tests")
        self.assertEqual(origin("samples/App.java"), "examples")
        self.assertEqual(origin("internal/store/store_test.go"), "tests")


if __name__ == "__main__":
    unittest.main()
