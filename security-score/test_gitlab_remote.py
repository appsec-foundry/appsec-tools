"""REQ-02: self-managed GitLab sources, authentication and destination boundaries."""

import contextlib
import io
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import unittest
from unittest import mock
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent / "scripts"))
import score as cli
import score_remote as remote
import score_remote_sources as remote_sources
import score_sources as sources


def aborted(text):
    """Structured output of an aborted run holds only the error object, never a result."""
    document = json.loads(text)
    if set(document) != {"error"} or set(document["error"]) != {"category", "retryable", "message"}:
        raise AssertionError(f"not an aborted-run document: {document}")
    return document["error"]


class GitLabRemoteTests(unittest.TestCase):
    HOST = "gitlab.internal:8443"
    REPO = f"https://{HOST}/group/team/project"
    TOKEN = "isolated-test-token"

    def setUp(self):
        proxy = mock.patch.object(remote, "proxy_for", return_value=None)
        proxy.start()
        self.addCleanup(proxy.stop)

    def test_host_and_port_come_from_the_repository_url(self):
        for host in ("gitlab.internal", self.HOST, "10.23.4.5:8443", "[fd12::8]:8443"):
            with self.subTest(host=host):
                self.assertEqual(
                    remote.repository_url(f"https://{host}/group/team/project.git"),
                    (host, "group/team/project"),
                )

    def test_git_suffix_and_bare_repository_url_select_identical_api_resources(self):
        selected = []
        for suffix in ("", ".git", ".git/"):
            output = io.StringIO()
            with (
                mock.patch.object(remote, "host_settings", return_value=([], "a" * 40, False)) as settings,
                mock.patch.object(remote, "get", return_value=(b"[]", 200)) as get,
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                cli.main(["--legacy-score", self.REPO + suffix, "--json"])
            selected.append((settings.call_args.args[:2], get.call_args.args[0]))
        self.assertEqual(selected[0], selected[1])
        self.assertEqual(selected[0], selected[2])

    def test_malformed_and_credential_bearing_urls_fail_before_network_access(self):
        for url in (
            "http://gitlab.internal/group/project",
            "https://user:secret@gitlab.internal/group/project",
            "https://gitlab.internal/group/../project",
            "https://gitlab.internal/group/%2e%2e/project",
            "https://gitlab.internal/group/project?token=secret",
            "https://gitlab.internal/group/project#secret",
            "https://gitlab.internal:0/group/project",
            "https://gitlab.internal:65536/group/project",
            "https://gitlab.internal:abc/group/project",
            "https://gitlab.internal:/group/project",
            "https://gitlab.internal\\other/group/project",
            "https://[fd12::8/group/project",
            "https://[fd12::8%25eth0]/group/project",
            "https://gitlab.internal\n/group/project",
        ):
            with self.subTest(url=url), mock.patch.object(remote, "get") as get:
                output, errors = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    self.assertEqual(cli.main(["--legacy-score", url, "--json"]), 1)
                get.assert_not_called()
                self.assertEqual(aborted(output.getvalue())["category"], "error")
                self.assertNotIn("secret", output.getvalue())
                self.assertNotIn("secret", errors.getvalue())

    def test_private_addresses_are_limited_to_the_selected_gitlab_instance(self):
        for address in (
            "10.23.4.5", "172.20.1.2", "192.168.2.3", "fd12::8",
            "100.64.1.31", "100.64.0.1", "100.127.255.254",
            "::ffff:100.64.1.31",
        ):
            rows = [(socket.AF_INET, 1, 6, "", (address, 8443))]
            with self.subTest(address=address), mock.patch.object(
                remote.socket, "getaddrinfo", return_value=rows
            ) as lookup:
                self.assertEqual(
                    remote.public_addresses("gitlab.internal", sources.Budget(), port=8443, allow_private=True),
                    rows,
                )
                lookup.assert_called_once_with("gitlab.internal", 8443, type=socket.SOCK_STREAM)
                with self.assertRaises(sources.SourceError):
                    remote.public_addresses("gitlab.com", sources.Budget())

    def test_metadata_loopback_multicast_and_mixed_dns_answers_remain_blocked(self):
        for address in (
            "127.0.0.1", "169.254.169.254", "100.100.100.200", "0.0.0.0",
            "224.0.0.1", "::1", "::", "fe80::1", "ff02::1", "::ffff:127.0.0.1",
            "::ffff:100.100.100.200",
        ):
            rows = [(socket.AF_INET, 1, 6, "", ("10.23.4.5", 8443)),
                    (socket.AF_INET, 1, 6, "", (address, 8443))]
            with self.subTest(address=address), mock.patch.object(
                remote.socket, "getaddrinfo", return_value=rows
            ):
                with self.assertRaises(sources.SourceError):
                    remote.public_addresses("gitlab.internal", sources.Budget(), port=8443, allow_private=True)

    def request(self, url=None, *, status=200, token_host=None, body=b"{}", tls_error=False, address="10.23.4.5", query=None):
        response = mock.Mock(status=status)
        response.getheader.return_value = None
        response.read.side_effect = [body, b""]
        connection = mock.Mock()
        connection.getresponse.return_value = response
        raw_socket = mock.Mock()
        if tls_error:
            connection._context.wrap_socket.side_effect = ssl.SSLCertVerificationError("isolated TLS failure")
        rows = [(socket.AF_INET, 1, 6, "", (address, 8443))]
        with (
            mock.patch.object(remote.socket, "getaddrinfo", return_value=rows),
            mock.patch.object(remote.socket, "socket", return_value=raw_socket),
            mock.patch.object(remote.http.client, "HTTPSConnection", return_value=connection) as factory,
        ):
            result = remote.get(
                url or f"https://{self.HOST}/api/v4/projects/group%2Fproject",
                sources.Budget(), token=self.TOKEN,
                token_host=token_host or self.HOST, gitlab_host=self.HOST,
                **({"body": query} if query is not None else {}),
            )
        return result, connection, raw_socket, factory

    def test_graphql_query_is_a_post_to_the_selected_instance_only(self):
        query = b'{"query": "{ project }"}'
        result, connection, _, _ = self.request(f"https://{self.HOST}/api/graphql", query=query)
        self.assertEqual(result, (b"{}", 200))
        self.assertEqual(connection.request.call_args.args, ("POST", "/api/graphql"))
        self.assertEqual(connection.request.call_args.kwargs["body"], query)
        headers = connection.request.call_args.kwargs["headers"]
        self.assertEqual(headers["Authorization"], "Bearer " + self.TOKEN)
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertNotIn("PRIVATE-TOKEN", headers)
        for url, arguments in (
            (f"https://{self.HOST}/api/v4/projects/group%2Fproject", {"gitlab_host": self.HOST}),
            (f"https://{self.HOST}/api/graphql?x=1", {"gitlab_host": self.HOST}),
            ("https://other.internal/api/graphql", {"gitlab_host": self.HOST}),
            ("https://gitlab.com/api/graphql", {"gitlab_host": self.HOST}),
            ("https://api.github.com/graphql", {}),
            ("https://gitlab.com/api/v4/projects/group%2Fproject", {}),
        ):
            with self.subTest(url=url), mock.patch.object(remote.socket, "socket") as connect:
                with self.assertRaises(sources.SourceError):
                    remote.get(url, sources.Budget(), body=query, **arguments)
                connect.assert_not_called()

    def test_private_connection_pins_the_checked_ip_and_keeps_tls_hostname_and_port(self):
        result, connection, raw, factory = self.request()
        self.assertEqual(result, (b"{}", 200))
        raw.connect.assert_called_once_with(("10.23.4.5", 8443))
        connection._context.wrap_socket.assert_called_once_with(raw, server_hostname="gitlab.internal")
        self.assertEqual(factory.call_args.args, ("gitlab.internal",))
        self.assertEqual(factory.call_args.kwargs["port"], 8443)
        context = factory.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        headers = connection.request.call_args.kwargs["headers"]
        self.assertEqual(headers["PRIVATE-TOKEN"], self.TOKEN)
        self.assertNotIn("Authorization", headers)

    def test_token_binding_includes_the_port(self):
        _, connection, _, _ = self.request(token_host="gitlab.internal:9443")
        headers = connection.request.call_args.kwargs["headers"]
        self.assertNotIn("PRIVATE-TOKEN", headers)
        self.assertNotIn("Authorization", headers)

    def test_shared_address_space_connects_to_selected_gitlab_with_tls_and_token(self):
        result, connection, raw, factory = self.request(address="100.64.1.31")
        self.assertEqual(result, (b"{}", 200))
        raw.connect.assert_called_once_with(("100.64.1.31", 8443))
        connection._context.wrap_socket.assert_called_once_with(
            raw, server_hostname="gitlab.internal"
        )
        self.assertTrue(factory.call_args.kwargs["context"].check_hostname)
        self.assertEqual(
            connection.request.call_args.kwargs["headers"]["PRIVATE-TOKEN"],
            self.TOKEN,
        )

    def test_request_cannot_escape_the_selected_origin_or_api(self):
        for url in (
            "https://other.internal/api/v4/projects/group%2Fproject",
            "https://gitlab.internal:9443/api/v4/projects/group%2Fproject",
            "https://gitlab.internal.evil:8443/api/v4/projects/group%2Fproject",
            "https://api.github.com/repos/example/project",
            f"https://{self.HOST}/login",
        ):
            with self.subTest(url=url), mock.patch.object(remote.socket, "socket") as connect:
                with self.assertRaises(sources.SourceError):
                    remote.get(url, sources.Budget(), token=self.TOKEN, token_host=self.HOST, gitlab_host=self.HOST)
                connect.assert_not_called()
        with self.assertRaises(sources.SourceError):
            remote.get(f"https://{self.HOST}/api/v4/projects/group%2Fproject", sources.Budget())

    def test_redirects_are_not_followed_and_tls_failures_do_not_fall_back(self):
        with self.assertRaisesRegex(sources.SourceError, "redirects are not followed"):
            self.request(status=302)
        result, connection, _, _ = self.request(tls_error=True)
        self.assertEqual(result, (None, 0))
        connection.request.assert_not_called()

    def test_dns_changes_are_checked_again_before_a_new_connection(self):
        connection = mock.Mock()
        response = mock.Mock(status=200)
        response.getheader.return_value = None
        response.read.side_effect = [b"{}", b""]
        connection.getresponse.return_value = response
        raw = mock.Mock()
        answers = [
            [(socket.AF_INET, 1, 6, "", ("10.23.4.5", 8443))],
            [(socket.AF_INET, 1, 6, "", ("169.254.169.254", 8443))],
        ]
        with (
            mock.patch.object(remote.socket, "getaddrinfo", side_effect=answers),
            mock.patch.object(remote.socket, "socket", return_value=raw),
            mock.patch.object(
                remote.http.client, "HTTPSConnection", return_value=connection
            ),
        ):
            url = f"https://{self.HOST}/api/v4/projects/group%2Fproject"
            self.assertEqual(
                remote.get(url, sources.Budget(), gitlab_host=self.HOST),
                (b"{}", 200),
            )
            with self.assertRaises(sources.SourceError):
                remote.get(url, sources.Budget(), gitlab_host=self.HOST)
        raw.connect.assert_called_once_with(("10.23.4.5", 8443))

    def scan(self, *, details=False, failure=None, graphql=None):
        source = b"requests.get(url, verify=True)\n"
        oid = remote_sources.blob_id(source, "b" * 40)
        requests = []

        def fetch(url, budget, **kwargs):
            requests.append((url, kwargs))
            if failure:
                return None, failure
            path = urlsplit(url).path
            if path == "/api/graphql":
                query = json.loads(kwargs["body"])
                self.assertEqual(query["variables"]["project"], "group/team/project")
                self.assertEqual(query["variables"]["ref"], "a" * 40)
                self.assertEqual(query["variables"]["paths"], ["app.py"])
                if graphql is not None:
                    return graphql
                nodes = [{"path": "app.py", "oid": oid, "rawTextBlob": source.decode()}]
                data = {"data": {"project": {"repository": {"blobs": {"nodes": nodes}}}}}
            elif path.endswith("/repository/branches/main"):
                data = {"protected": True, "commit": {"id": "a" * 40}}
            elif path.endswith("/approval_rules"):
                data = [{"approvals_required": 1, "applies_to_all_protected_branches": True}]
            elif path.endswith("/repository/tree"):
                data = [{"path": "app.py", "type": "blob", "mode": "100644", "id": oid}]
            elif path.endswith("/repository/blobs/" + oid + "/raw"):
                return source, 200
            elif path.endswith("/repository/commits"):
                data = [{"id": "a" * 40, "parent_ids": [], "title": "Initial", "author_email": "private@example.invalid", "committed_date": "2026-11-03T10:00:00Z"}]
            elif path.endswith("/repository/branches"):
                data = [{"name": "main"}]
            elif path.endswith("/projects/group%2Fteam%2Fproject"):
                data = {"default_branch": "main", "only_allow_merge_if_pipeline_succeeds": True}
            else:
                raise AssertionError(f"Unexpected API request: {url}")
            return json.dumps(data).encode(), 200

        output, errors = io.StringIO(), io.StringIO()
        args = [self.REPO, "--token-env", "ISOLATED_GITLAB_READ_TOKEN", "--json"]
        if details:
            args.append("--details")
        with (
            mock.patch.dict(os.environ, {"ISOLATED_GITLAB_READ_TOKEN": self.TOKEN}),
            mock.patch.object(remote, "get", side_effect=fetch),
            mock.patch.object(sources, "command", side_effect=AssertionError("Git must not run")),
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors),
        ):
            status = cli.main(["--legacy-score", *args])
        return status, output.getvalue(), errors.getvalue(), requests

    def test_remote_cli_reads_pinned_files_and_host_settings_without_a_clone(self):
        status, output, errors, requests = self.scan()
        result = json.loads(output)
        self.assertEqual(status, 0, errors)
        self.assertEqual(result["scope"]["repository"], self.REPO)
        self.assertEqual(result["scope"]["revision"], "a" * 40)
        self.assertEqual(result["coverage"]["files_downloaded"], 1)
        settings = {row["setting"]: row["status"] for row in result["host_settings"]}
        self.assertEqual(settings["default_branch_protection"], "set")
        self.assertEqual(settings["required_reviews"], "set")
        self.assertEqual(settings["successful_pipeline_before_merge"], "set")
        self.assertTrue(any("ref=" + "a" * 40 in url for url, _ in requests))
        self.assertEqual(
            sum(urlsplit(url).path == "/api/graphql" for url, _ in requests), 1
        )
        self.assertFalse(any("/blobs/" in url for url, _ in requests))
        for url, arguments in requests:
            self.assertEqual(urlsplit(url).netloc, self.HOST)
            self.assertEqual(arguments["token_host"], self.HOST)
            self.assertEqual(arguments["gitlab_host"], self.HOST)
        self.assertNotIn(self.TOKEN, output + errors)

    def test_unusable_graphql_falls_back_to_single_file_reads(self):
        for response in (
            (b'{"errors": [{"message": "unsupported"}]}', 200),
            (None, 404),
            (b'{"data": {"project": {"repository": {"blobs": {"nodes": '
             b'[{"path": "app.py", "oid": "OID", "rawTextBlob": "changed"}]}}}}}', 200),
        ):
            with self.subTest(response=response):
                status, output, errors, requests = self.scan(graphql=response)
                self.assertEqual(status, 0, errors)
                self.assertEqual(json.loads(output)["coverage"]["files_downloaded"], 1)
                self.assertEqual(sum("/blobs/" in url for url, _ in requests), 1)

    def test_details_history_uses_the_same_gitlab_origin_and_token(self):
        status, output, errors, requests = self.scan(details=True)
        result = json.loads(output)
        self.assertEqual(status, 0, errors)
        self.assertIn("overview", result)
        for suffix in ("/repository/commits", "/repository/branches"):
            selected = [(url, args) for url, args in requests if urlsplit(url).path.endswith(suffix)]
            self.assertEqual(len(selected), 1)
            self.assertEqual(selected[0][1]["gitlab_host"], self.HOST)
            self.assertEqual(selected[0][1]["token_host"], self.HOST)
        self.assertNotIn("private@example.invalid", output)

    def test_missing_or_invalid_token_fails_before_a_request(self):
        for token in (None, "", "isolated\r\ninjection"):
            environment = {} if token is None else {"ISOLATED_GITLAB_READ_TOKEN": token}
            with mock.patch.dict(os.environ, environment, clear=True), mock.patch.object(remote, "get") as get:
                output, errors = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    status = cli.main(["--legacy-score", self.REPO, "--token-env", "ISOLATED_GITLAB_READ_TOKEN", "--json"])
                self.assertEqual(status, 1)
                aborted(output.getvalue())
                get.assert_not_called()
                self.assertNotIn("injection", output.getvalue())
                self.assertNotIn("injection", errors.getvalue())

    def test_unauthorized_or_missing_project_does_not_produce_a_score_or_leak_token(self):
        for failure, category in ((401, "access"), (403, "access"), (404, "not_found")):
            with self.subTest(status=failure):
                status, output, errors, _ = self.scan(failure=failure)
                self.assertEqual(status, 1)
                self.assertEqual(aborted(output)["category"], category)
                self.assertNotIn("score\"", output)
                self.assertIn("No score", errors)
                self.assertNotIn(self.TOKEN, errors)
                self.assertNotIn(self.TOKEN, output)

    def test_missing_project_names_group_urls_and_the_github_enterprise_option(self):
        status, output, errors, _ = self.scan(failure=404)
        self.assertEqual(status, 1)
        message = aborted(output)["message"]
        self.assertIn("names a project, not a group", message)
        self.assertIn("--platform github", message)
        self.assertIn(message, errors)

    def test_analyzer_is_not_invoked_for_a_self_managed_url(self):
        with mock.patch.object(cli, "command") as command:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["--legacy-score", self.REPO, "--engine", "analyzer"]), 1)
            command.assert_not_called()


class GitHubEnterpriseRemoteTests(unittest.TestCase):
    HOST = "github.example.internal"
    REPO = f"https://{HOST}/org/project"
    API = f"https://{HOST}/api/v3/repos/org/project"
    TOKEN = "isolated-test-token"

    def setUp(self):
        proxy = mock.patch.object(remote, "proxy_for", return_value=None)
        proxy.start()
        self.addCleanup(proxy.stop)

    def scan(self, *args, failure=None, token=True):
        source = b"eval(payload)\n"
        oid = remote_sources.blob_id(source, "b" * 40)
        requests = []

        def fetch(url, budget, **kwargs):
            requests.append((url, kwargs))
            if failure:
                return None, failure
            path = urlsplit(url).path
            if url == self.API:
                data = {"default_branch": "main", "private": True}
            elif path.endswith("/branches/main"):
                data = {"protected": False, "commit": {"sha": "a" * 40}}
            elif path.endswith("/git/trees/" + "a" * 40):
                data = {"truncated": False, "tree": [
                    {"path": "app.py", "type": "blob", "mode": "100644", "sha": oid, "size": len(source)},
                ]}
            elif path.endswith("/git/blobs/" + oid):
                return source, 200
            elif path.endswith("/commits"):
                data = [{"sha": "a" * 40, "parents": [], "commit": {"message": "Initial"}}]
            elif path.endswith("/branches"):
                data = [{"name": "main"}]
            else:
                raise AssertionError(f"Unexpected API request: {url}")
            return json.dumps(data).encode(), 200

        output, errors = io.StringIO(), io.StringIO()
        environment = {"ISOLATED_GHE_READ_TOKEN": self.TOKEN} if token else {}
        selection = ["--token-env", "ISOLATED_GHE_READ_TOKEN"] if token else []
        with (
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch.object(remote, "get", side_effect=fetch),
            mock.patch.object(sources, "command", side_effect=AssertionError("Git must not run")),
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors),
        ):
            status = cli.main(["--legacy-score", *args, *selection, "--json"])
        return status, output.getvalue(), errors.getvalue(), requests

    def test_enterprise_server_is_read_through_its_v3_api_only(self):
        status, output, errors, requests = self.scan(self.REPO, "--platform", "github")
        self.assertEqual(status, 0, errors)
        result = json.loads(output)
        self.assertEqual(result["scope"]["repository"], self.REPO)
        self.assertEqual(result["coverage"]["files_downloaded"], 1)
        self.assertTrue(any(row["rule"] == "PY-EXEC" for row in result["findings"]))
        settings = {row["setting"]: row["status"] for row in result["host_settings"]}
        self.assertEqual(settings["default_branch_protection"], "not_set")
        for url, kwargs in requests:
            self.assertTrue(url.startswith(self.API + "/") or url == self.API, url)
            self.assertEqual(kwargs["github_host"], self.HOST)
            self.assertNotIn("gitlab_host", kwargs)
            self.assertEqual(kwargs["token_host"], self.HOST)
            self.assertNotIn("body", kwargs)

    def test_enterprise_history_in_details_uses_the_same_api(self):
        status, output, errors, requests = self.scan(self.REPO, "--platform", "github", "--details")
        self.assertIn(status, {0, 2}, errors)
        history = json.loads(output)["overview"]["development"]["history"]
        self.assertNotIn("unavailable", history)
        self.assertTrue(any(url.startswith(self.API + "/commits?") for url, _ in requests))

    def test_anonymous_enterprise_sources_never_use_the_github_com_raw_host(self):
        status, _, errors, requests = self.scan(self.REPO, "--platform", "github", token=False)
        self.assertEqual(status, 0, errors)
        self.assertFalse(any("githubusercontent" in url or "api.github.com" in url for url, _ in requests))

    def test_missing_enterprise_repository_names_the_repository_without_the_platform_hint(self):
        status, output, _, _ = self.scan(self.REPO, "--platform", "github", failure=404)
        self.assertEqual(status, 1)
        error = aborted(output)
        self.assertEqual(error["category"], "not_found")
        self.assertIn("names a repository", error["message"])
        self.assertNotIn("--platform", error["message"])

    def test_platform_selection_is_validated_before_network_access(self):
        for args in (
            [f"https://{self.HOST}/org/team/project", "--platform", "github"],
            [f"https://{self.HOST}/org", "--platform", "github"],
            ["https://github.com/org/project", "--platform", "gitlab"],
            ["https://gitlab.com/group/project", "--platform", "github"],
        ):
            with self.subTest(args=args):
                status, output, _, requests = self.scan(*args)
                self.assertEqual(status, 1)
                self.assertEqual(aborted(output)["category"], "error")
                self.assertEqual(requests, [])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exit_status:
                cli.main([".", "--platform", "github"])
        self.assertEqual(exit_status.exception.code, 2)

    def test_matching_platform_for_a_public_host_is_accepted(self):
        self.assertEqual(
            remote.remote_target("https://github.com/org/project", "github"),
            ("github.com", "org/project", "github"),
        )
        self.assertEqual(
            remote.remote_target(f"https://{self.HOST}/group/team/project"),
            (self.HOST, "group/team/project", "gitlab"),
        )

    def request(self, url, **kwargs):
        response = mock.Mock(status=200)
        response.getheader.return_value = None
        response.read.side_effect = [b"{}", b""]
        connection = mock.Mock()
        connection.getresponse.return_value = response
        rows = [(socket.AF_INET, 1, 6, "", ("10.23.4.5", 443))]
        with (
            mock.patch.object(remote.socket, "getaddrinfo", return_value=rows),
            mock.patch.object(remote.socket, "socket", return_value=mock.Mock()),
            mock.patch.object(remote.http.client, "HTTPSConnection", return_value=connection),
        ):
            result = remote.get(url, sources.Budget(), github_host=self.HOST, **kwargs)
        return result, connection

    def test_enterprise_token_is_a_bearer_token_bound_to_the_selected_host(self):
        result, connection = self.request(self.API, token=self.TOKEN, token_host=self.HOST)
        self.assertEqual(result, (b"{}", 200))
        headers = connection.request.call_args.kwargs["headers"]
        self.assertEqual(headers["Authorization"], "Bearer " + self.TOKEN)
        self.assertNotIn("PRIVATE-TOKEN", headers)
        _, connection = self.request(self.API, token=self.TOKEN, token_host="other.internal")
        self.assertNotIn("Authorization", connection.request.call_args.kwargs["headers"])

    def test_enterprise_requests_cannot_leave_the_selected_host_or_repository_api(self):
        for url, kwargs in (
            (f"https://{self.HOST}/api/v4/projects/org%2Fproject", {}),
            (f"https://{self.HOST}/api/graphql", {"body": b"{}"}),
            (f"https://{self.HOST}/login", {}),
            ("https://other.internal/api/v3/repos/org/project", {}),
            ("https://api.github.com/repos/org/project", {}),
            ("https://raw.githubusercontent.com/org/project/main/app.py", {}),
        ):
            with self.subTest(url=url), mock.patch.object(remote.socket, "socket") as connect:
                with self.assertRaises(sources.SourceError):
                    remote.get(url, sources.Budget(), github_host=self.HOST, **kwargs)
                connect.assert_not_called()
        with self.assertRaises(sources.SourceError):
            remote.get(self.API, sources.Budget(), github_host=self.HOST, gitlab_host=self.HOST)


class AbortedRunTests(unittest.TestCase):
    def run_cli(self, *args, error):
        output, errors = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cli, "select_remote", side_effect=error),
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors),
        ):
            status = cli.main(["https://github.com/org/project", *args])
        return status, output.getvalue(), errors.getvalue()

    def test_unresolvable_host_is_a_retryable_network_failure(self):
        with mock.patch.object(remote.socket, "getaddrinfo", side_effect=OSError("isolated")):
            with self.assertRaises(sources.RemoteError) as raised:
                remote.public_addresses("github.example.internal", sources.Budget())
        self.assertEqual(sources.error_category(raised.exception), ("network", True))

    def test_time_limit_is_not_marked_retryable(self):
        status, output, _ = self.run_cli("--json", error=sources.BudgetExceeded("Time budget exhausted."))
        self.assertEqual(status, 1)
        self.assertEqual(aborted(output), {
            "category": "time_limit", "retryable": False, "message": "Time budget exhausted.",
        })

    def test_yaml_and_plain_output_report_the_same_failure(self):
        error = sources.RemoteError("Repository source: connection failed. No score is available.", 0)
        status, output, errors = self.run_cli("--yaml", error=error)
        self.assertEqual(status, 3)
        self.assertEqual(output.splitlines(), [
            '"error":',
            '  "category": "network"',
            '  "retryable": true',
            '  "message": "Repository source: connection failed. No score is available."',
        ])
        self.assertIn("connection failed", errors)
        status, output, errors = self.run_cli(error=error)
        self.assertEqual((status, output), (3, ""))
        self.assertIn("connection failed", errors)
        status, output, _ = self.run_cli("--quiet", error=error)
        self.assertEqual((status, output), (3, ""))


if __name__ == "__main__":
    unittest.main()
