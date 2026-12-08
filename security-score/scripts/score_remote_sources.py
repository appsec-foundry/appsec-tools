"""Select remote sources from a pinned Git tree, without downloading an archive."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import hashlib
import json
import re
import threading
from urllib.parse import quote

from score_reporting import source_priority
from score_sources import (
    MAX_BYTES,
    MAX_ENTRIES,
    MAX_FILE,
    MAX_FILES,
    BudgetExceeded,
    RateLimited,
    RemoteError,
    SourceError,
    decode,
    relative,
    repository_scope,
)


MAX_INDEX = 8 * 1024 * 1024
MAX_PARALLEL = 8
# Files per GitLab GraphQL request; one connection page holds at most 100 nodes.
GRAPHQL_BATCH = 50
MAX_GRAPHQL = 16 * 1024 * 1024
GRAPHQL_SECONDS = 20
GRAPHQL_BLOBS = (
    "query($project: ID!, $ref: String!, $paths: [String!]!, $count: Int!) {"
    " project(fullPath: $project) { repository {"
    " blobs(ref: $ref, paths: $paths, first: $count) { nodes { path oid rawTextBlob } }"
    " } } }"
)


def default_platform(host):
    return "github" if host == "github.com" else "gitlab"


def api_root(host, platform):
    """REST API root of the selected host; GitHub Enterprise Server serves /api/v3."""
    if platform == "github":
        return "https://api.github.com" if host == "github.com" else f"https://{host}/api/v3"
    return f"https://{host}/api/v4"


def read_json(read, url, budget, expected=dict, *, limit=MAX_INDEX):
    budget.check()
    if limit <= 0:
        raise SourceError("Repository file listing exceeds the 8 MiB metadata limit.")
    raw = read(url, limit=limit)
    if len(raw) > limit:
        raise SourceError("Repository file listing exceeds the 8 MiB metadata limit.")
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise SourceError(
            "Repository file listing is invalid; no score is available."
        ) from None
    if not isinstance(value, expected):
        raise SourceError(
            "Repository file listing has an unexpected format; no score is available."
        )
    return value, len(raw)


def tree_entries(host, project, revision, budget, read, *, exclusions=None, platform=None):
    exclusions = [] if exclusions is None else exclusions
    platform = platform or default_platform(host)
    if platform == "github":
        tree, _ = read_json(
            read,
            f"{api_root(host, platform)}/repos/{project}/git/trees/{revision}?recursive=1",
            budget,
        )
        if type(tree.get("truncated")) is not bool or not isinstance(
            tree.get("tree"), list
        ):
            raise SourceError(
                "Repository file listing is incomplete or truncated; no score is available."
            )
        # One request lists the whole tree, so its length costs no host requests.
        entries = tree["tree"]
        if len(entries) > MAX_ENTRIES:
            exclusions.append(
                {"file": "repository-tree", "reason": "repository entry limit"}
            )
        if tree["truncated"]:
            exclusions.append(
                {"file": "repository-tree", "reason": "truncated repository listing"}
            )
        return entries[:MAX_ENTRIES]
    base = (
        f"https://{host}/api/v4/projects/{quote(project, safe='')}/repository/tree"
    )
    entries, metadata_bytes = [], 0
    for page in range(1, MAX_FILES // 100 + 2):
        try:
            rows, size = read_json(
                read,
                f"{base}?ref={revision}&recursive=true&per_page=100&page={page}",
                budget,
                list,
                limit=MAX_INDEX - metadata_bytes,
            )
        except BudgetExceeded:
            if not entries:
                raise
            exclusions.append(
                {"file": "repository-tree", "reason": "source time budget"}
            )
            return entries
        metadata_bytes += size
        if len(rows) > 100:
            raise SourceError("Repository file listing has an invalid page size.")
        entries.extend(rows)
        if len(entries) > MAX_FILES:
            exclusions.append(
                {"file": "repository-tree", "reason": "repository entry limit"}
            )
            return entries[:MAX_FILES]
        if len(rows) < 100:
            return entries[:MAX_FILES]
        if len(entries) >= MAX_FILES:
            exclusions.append(
                {"file": "repository-tree", "reason": "repository entry limit"}
            )
            return entries[:MAX_FILES]
    raise SourceError("Repository file listing did not finish within the entry limit.")


def blob_id(data, oid):
    """Git object ID of blob content, in the hash format of the listed ID."""
    digest = hashlib.sha1 if len(oid) == 40 else hashlib.sha256
    return digest(b"blob %d\0" % len(data) + data).hexdigest()


def graphql_blobs(host, project, revision, entries, read):
    """Contents of listed blobs in one request, kept only when they hash to the listed ID.

    Unverified, missing or non-text nodes stay absent so the caller reads them singly.
    """
    wanted = {path: oid for path, oid, _, _ in entries}
    body = json.dumps(
        {
            "query": GRAPHQL_BLOBS,
            "variables": {
                "project": project,
                "ref": revision,
                "paths": list(wanted),
                "count": len(wanted),
            },
        }
    ).encode()
    raw = read(
        f"https://{host}/api/graphql",
        limit=MAX_GRAPHQL,
        body=body,
        seconds=GRAPHQL_SECONDS,
    )
    try:
        nodes = json.loads(raw)["data"]["project"]["repository"]["blobs"]["nodes"]
    except (ValueError, RecursionError, KeyError, TypeError):
        raise SourceError("GitLab GraphQL blob response is unusable.") from None
    if not isinstance(nodes, list):
        raise SourceError("GitLab GraphQL blob response is unusable.")
    found = {}
    for node in nodes:
        if not isinstance(node, dict):
            continue
        path, text = node.get("path"), node.get("rawTextBlob")
        oid = wanted.get(path) if isinstance(path, str) else None
        if oid is None or node.get("oid") != oid or not isinstance(text, str):
            continue
        try:
            data = text.encode("utf-8")
        except UnicodeError:
            continue
        if blob_id(data, oid) == oid:
            found[path] = data
    return found


def select_files(
    host, project, revision, budget, read, *, authenticated=False, graphql=False,
    platform=None,
):
    platform = platform or default_platform(host)
    selected, exclusions, paths = [], [], set()
    # Pagination must leave time to download sources from the retained pages.
    entries = tree_entries(
        host, project, revision, budget.portion(0.25), read, exclusions=exclusions,
        platform=platform,
    )
    for entry in entries:
        if not isinstance(entry, dict):
            raise SourceError("Repository file listing contains an invalid entry.")
        path = relative(entry.get("path"))
        if path != entry["path"]:
            raise SourceError("Repository file listing contains a noncanonical path.")
        if path in paths:
            raise SourceError(
                "Repository file listing contains duplicate source paths."
            )
        paths.add(path)
        kind, mode = entry.get("type"), entry.get("mode")
        if not isinstance(kind, str) or not isinstance(mode, str):
            raise SourceError("Repository file listing contains an invalid entry type.")
        if kind == "tree" and mode == "040000":
            continue
        if (kind, mode) not in {
            ("blob", "100644"),
            ("blob", "100755"),
            ("blob", "120000"),
            ("commit", "160000"),
        }:
            raise SourceError("Repository file listing contains an invalid entry type.")
        if mode in {"120000", "160000"}:
            exclusions.append({"file": path, "reason": "link or submodule"})
            continue
        reason = repository_scope(path)
        if reason:
            exclusions.append({"file": path, "reason": reason})
            continue
        oid = entry.get("sha") if platform == "github" else entry.get("id")
        if not isinstance(oid, str) or not re.fullmatch(
            r"[0-9a-f]{40}(?:[0-9a-f]{24})?", oid
        ):
            raise SourceError("Repository file listing contains an invalid object ID.")
        size = entry.get("size")
        if (platform == "github" or size is not None) and (
            type(size) is not int or size < 0
        ):
            raise SourceError("Repository file listing contains an invalid file size.")
        if size is not None:
            if size > MAX_FILE:
                exclusions.append({"file": path, "reason": "oversized"})
                continue
        selected.append((path, oid, mode, size))

    # Apply the aggregate bound to a deterministic sample rather than throwing
    # away every source when a large repository cannot fit within it.
    kept, declared_bytes = [], 0
    for entry in sorted(selected, key=lambda row: source_priority(row[0])):
        path, _, _, size = entry
        if len(kept) >= MAX_FILES:
            exclusions.append({"file": path, "reason": "source file limit"})
            continue
        if size is not None and declared_bytes + size > MAX_BYTES:
            exclusions.append({"file": path, "reason": "source byte limit"})
            continue
        declared_bytes += size or 0
        kept.append(entry)
    selected = kept

    # One rate-limit response stops further downloads: every later request
    # would be rejected as well and only prolongs the host's limit.
    limited = threading.Event()
    # A host without usable GraphQL blobs is read file by file for the rest of the scan.
    graphql_off = threading.Event()

    def received(path, mode, size, data):
        if len(data) > MAX_FILE:
            raise SourceError(
                f"Selected source {path} exceeds the 512 KiB file limit; no score is available."
            )
        if size is not None and len(data) != size:
            raise SourceError(
                "A remote source does not match its listed size; no score is available."
            )
        return path, decode(data), mode, len(data), None

    def download(entry, data=None):
        path, oid, mode, size = entry
        budget.check()
        if limited.is_set():
            return path, None, mode, 0, {"reason": "API rate limit"}
        if data is not None:
            if len(data) > MAX_FILE:
                return path, None, mode, 0, {"reason": "oversized"}
            return received(path, mode, size, data)
        if host == "github.com" and not authenticated:
            url = f"https://raw.githubusercontent.com/{project}/{revision}/{quote(path, safe='/')}"
        elif platform == "github":
            url = f"{api_root(host, platform)}/repos/{project}/git/blobs/{oid}"
        else:
            url = f"https://{host}/api/v4/projects/{quote(project, safe='')}/repository/blobs/{oid}/raw"
        try:
            data = read(url, limit=MAX_FILE, accept="application/vnd.github.raw+json")
        except BudgetExceeded:
            raise
        except RateLimited as error:
            limited.set()
            return (
                path,
                None,
                mode,
                0,
                {"reason": "API rate limit", "detail": f"HTTP {error.status}"},
            )
        except SourceError as error:
            # A failed individual request does not invalidate other pinned
            # sources. Do not expose raw network diagnostics in the result.
            detail = (
                f"HTTP {error.status}"
                if isinstance(error, RemoteError) and error.status
                else "connection failed"
                if isinstance(error, RemoteError)
                else "request failed or response rejected"
            )
            return (
                path,
                None,
                mode,
                0,
                {"reason": "source download failed", "detail": detail},
            )
        return received(path, mode, size, data)

    def download_unit(unit):
        """Read a batch through GraphQL where possible and the rest singly."""
        fetched = {}
        if graphql and not graphql_off.is_set() and not limited.is_set():
            budget.check()
            try:
                fetched = graphql_blobs(host, project, revision, unit, read)
            except BudgetExceeded:
                raise
            except RateLimited as error:
                limited.set()
                return [
                    (path, None, mode, 0, {"reason": "API rate limit", "detail": f"HTTP {error.status}"})
                    for path, _, mode, _ in unit
                ]
            except SourceError:
                fetched = {}
            if not fetched:
                graphql_off.set()
        results = []
        for entry in unit:
            try:
                results.append(download(entry, fetched.get(entry[0])))
            except BudgetExceeded:
                # Keep completed files; unread ones are marked after selection.
                break
        return results

    files, total = {}, 0

    def retain(future):
        nonlocal total
        if future.cancelled():
            return
        try:
            results = future.result()
        except BudgetExceeded:
            return
        for path, text, mode, size, error in results:
            if total + size > MAX_BYTES:
                exclusions.append({"file": path, "reason": "source byte limit"})
            elif error:
                exclusions.append({"file": path, **error})
            elif text is None:
                exclusions.append({"file": path, "reason": "binary or non-UTF-8"})
            else:
                files[path] = {"text": text, "executable": mode == "100755"}
            total += size

    step = GRAPHQL_BATCH if graphql else 1
    units = [selected[i : i + step] for i in range(0, len(selected), step)]

    # Keep only a bounded number of active and queued requests.
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as pool:
        pending, remaining = {}, iter(units)
        try:
            while True:
                budget.check()
                if total >= MAX_BYTES or limited.is_set():
                    break
                while len(pending) < MAX_PARALLEL:
                    entry = next(remaining, None)
                    if entry is None:
                        break
                    pending[pool.submit(download_unit, entry)] = entry
                if not pending:
                    break
                done, _ = wait(
                    pending, timeout=budget.remaining(), return_when=FIRST_COMPLETED
                )
                for future in sorted(done, key=lambda item: pending[item][0][0]):
                    pending.pop(future)
                    retain(future)
                if not done:
                    budget.check()
        except BudgetExceeded:
            pass
        finally:
            for future in pending:
                future.cancel()
    # The executor waits for active bounded requests to settle. Retain any
    # successful completions from that interval as well, even at the deadline.
    for future in sorted(pending, key=lambda item: pending[item][0][0]):
        retain(future)
    recorded = set(files) | {row["file"] for row in exclusions}
    for path, _, _, _ in selected:
        if path not in recorded:
            exclusions.append(
                {
                    "file": path,
                    "reason": "source byte limit"
                    if total >= MAX_BYTES
                    else "API rate limit"
                    if limited.is_set()
                    else "source time budget",
                }
            )
    return dict(sorted(files.items())), sorted(exclusions, key=lambda row: row["file"])
