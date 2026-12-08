# Requirements for Security Score

Core requirements for Security Score. Usage and output are described in the
[README](README.md), the calculation in the [scoring reference](references/scoring.md).
Tests pin the exact behavior.

- **REQ-01 — Standalone and deterministic.** The default engine uses only the
  bundled rules, without AppSec Analyzer or model calls. The same sources, rules,
  and settings give the same security result, and each result names its rule and
  scoring versions; observational timing and network metadata are excluded from
  this guarantee.

- **REQ-02 — Repositories and changes.** Scan local checkouts and HTTPS repository
  URLs on GitHub.com, GitLab.com, and explicitly selected self-managed GitLab
  instances and GitHub Enterprise Server, including repository-host security
  settings. Authenticate private reads through explicit or automatic token
  environment variable selection.
  Analyze changes (staged, unstaged, commits, revision ranges, patches) and
  state the compared versions. Checks cover data access, frontend output, CSP and
  other browser security headers, token verification, password hashing, session and
  CORS settings, credentials, hardening including container privileges, a narrow set
  of Terraform misconfigurations, and the dependency, CI workflow and build supply
  chain, including GitLab CI. Terraform stays a narrow set; a full policy catalog is
  left to dedicated tools.

- **REQ-03 — Compact score and detailed overview.** For repository assessments, show only the overall 0–100 score and its plain-language rating by default. Use the lowest rated subscore as the overall score; serious weaknesses must limit the result, but the score is an indication of repository security: a single finding of high or lower severity must not alone give the lowest rating, and a large repository must not score worse merely for repeating one pattern. An uncertain number is preferred to none: label it partial unless all applicable areas have a complete basis or confirmed deductions alone make it unfavorable (below 70). Review hints deduct a reduced, centrally configured share without a severity cap and never make a value conclusive. Only when no area has any evidence is the overall result Not assessed. With `--details`, show the area subscores, evidence and calculation in a clear, colored overview with bars, and include the tool version. Changes retain a separate security-relevance assessment without a numeric score.

- **REQ-04 — Evidence and limits.** Distinguish findings, supported controls, unknowns and exclusions, and report coverage and incomplete checks separately from ratings. Leave areas without any evidence unassessed; a scored finding, a review hint or a recognized control rates an area despite wider gaps, labelled partial where those gaps could change it. Application source in a language without rules leaves the application areas limited instead of being ignored; shell scripts do not. Unlabelled positive ratings require evidence of effective protection; a partial number does not establish it. Technology presence, high scores and absence of findings do not establish safety, and missing evidence does not establish low change relevance.

- **REQ-05 — Fast and bounded.** Repository scans use a default budget of about 60 seconds with bounded processing. Retain available evidence when processing is incomplete and state what was not covered.

- **REQ-06 — Analyzer only on request.** AppSec Analyzer is used only when selected
  explicitly. The internal engine stays the default, even when Analyzer is installed.

- **REQ-07 — Explainable calculation.** Publish understandable, manually reproducible criteria and calculations, centrally editable scoring values, and comparison examples. Count each underlying weakness once, bound repeated locations of one criterion, let independent weaknesses add up, and prevent unrelated strengths from offsetting serious weaknesses. Detailed output explains the subscores, decisive evidence and gaps.

- **REQ-08 — Console and structured output.** Repository scans show only the overall score and plain-language rating by default; `--details` adds the colored overview, bars, evidence and tool version. JSON/YAML preserve the structured evidence. `--quiet` retains numeric output; all modes preserve actual completion status, keep progress on stderr, and prevent terminal-control injection. Detailed output includes elapsed time as observational metadata only.

- **REQ-09 — End-to-end check before release.** Changes to URL scanning or console
  output need a live run of the installed CLI against
  `https://github.com/juice-shop/juice-shop` before release. Once enabled, this test
  fails on missing evidence, crashes, or a missed deadline instead of skipping.

- **REQ-10 — Architecture and service profiles.** Report recognized architecture traits, authentication services and concrete SSO endpoints, and configured or lockfile-observed artifact repositories with their evidence. Preserve useful endpoint paths without credentials or query tokens, and distinguish declarations from runtime use. Technology and endpoint inventories give no score credit; evidenced security-design weaknesses can affect the architecture subscore.

- **REQ-11 — Security headers as positive evidence.** Browser security headers
  other than CSP count only as positive evidence. A missing, disabled, or
  dynamically set header is neither a finding nor an unclear check, because
  proxies and platform configuration outside the repository can set it.

- **REQ-12 — Credentials stay out of results.** Credential checks report file and
  line, never the value. Files on the sensitive list are not read or downloaded;
  they are recognized by path alone. Only formats with a fixed prefix count, because
  entropy guesses would flood the score with false findings.

- **REQ-13 — Known vulnerabilities stay outside the score.** Known dependency
  vulnerabilities do not change score or grade, because feed data changes daily and
  REQ-01 requires the same sources to give the same result. A scan must not send
  dependency names to a third party unless the user selects that explicitly.

- **REQ-14 — Controls outside the repository.** Signals that can equally be set
  outside the repository, such as SBOMs, signed releases, update tooling, security
  policies, and non-root container settings, count only as positive evidence. Their
  absence is neither a finding nor an unclear check.

- **REQ-15 — Repository overview only with `--details`.** A repository scan with
  `--details` adds languages, files, technologies and development signals such as
  branches, pull or merge request markers, process files and CI, plus recognized
  route declaration counts without individual paths or author addresses; show
  totals, HTTP methods and API kinds separately, recognizing supported GraphQL
  server registrations and inferring REST from API namespaces or JSON response
  handlers, with the inference marked and remaining HTTP declarations unclassified.
  Only such a run collects them: any other scan does no extra file, Git or host API
  work and does not load this code.
  The overview never changes score, grade, findings or exit status.

- **REQ-16 — Technology risks are hints, not findings.** The overview names insecure
  or end-of-life technology from a bundled list. Because it runs only with
  `--details`, it cannot deduct points: a score must not depend on the output mode.
  End of life is a fixed limit in that list, never a comparison with today's date,
  so the same sources give the same result (REQ-01). Version-specific vulnerabilities
  stay outside (REQ-13).

- **REQ-17 — Authentication evidence follows recognized calls.** Password hashing
  checks follow simple JavaScript/TypeScript helpers through one relative import
  into already-selected complete source files and distinguish fast general-purpose
  hashes from password KDFs. JWT option checks apply to recognized verification
  calls; unresolved verification options remain unclear, and unrelated option
  objects never establish authentication evidence.

- **REQ-18 — Targeted authentication checks.** Recognize explicit unsafe OAuth
  flow choices, disabled SAML audience or time validation, and direct comparisons
  of request passwords with stored password fields in supported source patterns.
  Missing settings alone must not imply a vulnerability or disregard equivalent
  controls supplied by a protocol or library.

- **REQ-19 — Identity providers and grants.** Report recognized identity servers,
  endpoint roles and OAuth grants with source locations, distinguishing requested,
  configured and merely supported grants. Link a grant to a server only from
  explicit evidence, leave dynamic configuration unresolved, and omit credentials,
  paths and query parameters from reported server origins.

- **REQ-20 — TLS and certificate configuration evidence.** Report recognized TLS
  APIs/listeners and certificate or trust configuration as positive evidence only,
  without reading certificate or key material or inferring deployment protection.
  Explicitly disabled client certificate or hostname verification is a finding;
  server-side TLS semantics must not be confused with client verification.

- **REQ-21 — User-selected checks.** Allow users to list, select and omit bundled
  check groups or individual rule IDs for internal repository scans; the default
  remains the complete enabled catalog. Reject unknown or empty selections, report
  the chosen scope and withhold a full repository grade for a subset.

- **REQ-22 — Detailed scan progress.** Detailed text mode reports preparation,
  file-check progress and major scan stages on stderr. Progress must not corrupt
  structured output, quiet output, findings or exit statuses.

- **REQ-23 — Network usage in details.** Internal scans with `--details` report
  HTTP request attempts and response body bytes read, in total and per host,
  including metadata and overview requests and discarded reads. State the
  measurement boundaries, expose no credentials or request paths, and add no
  requests or changes to scoring, exit status, plain output or quiet output;
  JSON/YAML with details includes the counters as `network`.

- **REQ-24 — Automatic host-bound credentials.** An explicit `--token-env`
  selection takes precedence. Otherwise, remote reads start anonymously and may
  retry once with a token environment variable configured by the user for that
  exact HTTPS origin when authentication is needed, falling back to `GIT_TOKEN`
  if no mapping matches and that variable is set. Bind either automatic selection
  to the selected repository's HTTPS API origin; never use credential mappings
  from the scanned repository or send a token to another origin.

- **REQ-25 — Proxy support.** Honor user-configured HTTP proxies and host
  exclusions for HTTPS repository scans. Preserve destination validation and
  verified TLS for repository credentials, and report proxy failures instead of
  falling back to a direct connection.

- **REQ-26 — Automatic architecture assessment.** Assess Architecture & isolation automatically from recognized data-access boundaries and declared isolation and privilege controls. Base scores on concrete weaknesses or sufficient independent control evidence; a missing manual architecture review alone must not prevent assessment of these supported checks. Report unsupported wider architecture separately, without awarding points for technology presence.

- **REQ-27 — Compose service profiles.** Report declared Docker Compose settings per service, with source locations, covering network exposure, privileges, mounts, image references and operating controls. Distinguish missing and unresolved settings, and do not infer an effective merged deployment or award score credit from the profile alone.

- **REQ-28 — AI & agents area.** Assess model input and output handling in supported source code and committed agent and MCP configuration as a separate subscore under the same evidence rules as the other areas, and list recognized model calls, tools and agent configuration in `--details` without score credit. The area is not applicable only when a complete scan of all checks recognizes no AI SDK, model call, model declaration or agent configuration, so that repositories without AI keep their result. Data flows are followed only within one file and scope; prompts, credentials and arbitrary configuration values never appear in results.

- **REQ-29 — Declared LLM profile.** Report recognized provider API families, model identifiers, selected call options and model endpoint classes with source evidence in details and structured output, without score credit. Distinguish literal declarations from unresolved dynamic values, and do not infer the active model, service operator, deployment location or effective configuration from SDKs or unmerged configuration files. Expose only selected non-sensitive values, never prompts, credential-shaped model identifiers or endpoint credentials and query parameters.

- **REQ-30 — Bounded host API usage.** Remote scans keep the number of host
  API requests well below the number of selected files where the host allows
  batching, because per-file requests exhaust host rate limits on large
  repositories. Batched GitLab reads are read-only GraphQL queries to the
  selected origin, and each file is used only if its content matches the listed
  Git object ID. After a rate-limit response, the scan sends no further source
  requests.

- **REQ-31 — Java, Kotlin, Spring Boot and Go.** Read Java, Kotlin and Go
  application source and Maven, Gradle and `go.mod` declarations under the same
  evidence rules as Python and JavaScript/TypeScript, with Spring Boot data access,
  Spring Security and Actuator settings as the priority. Source the lexer cannot
  read reliably, such as an unterminated literal, leaves its checks unclear
  instead of clean. A recognized request value that reaches SQL text or a command
  within one method is a finding, not a review hint, and owns the generic
  observation at that location; a preceding validation or transformation leaves
  it for review. Gradle dependency locking and verification metadata count as
  supply-chain controls only when the build does not relax them.

- **REQ-32 — Score scope and large repositories.** A repository score reads
  application sources, declarations and deployment files, not tests, examples or
  bundled third-party code such as minified libraries, so that it indicates the
  security of what the repository itself runs. Limits bound the sources read,
  not the files listed: when a repository exceeds them, the highest-priority
  sources are scored and the unread rest is reported, instead of no score.

- **REQ-33 — Self-managed host platform.** A self-managed host is read through
  the GitLab API unless `--platform github` selects GitHub Enterprise Server, so
  existing GitLab invocations keep working. A URL must name a single repository;
  a GitHub organization path is rejected before any request, and a 404 explains
  that group URLs and an unselected platform are possible causes.

- **REQ-34 — Machine-readable failures.** A run that stops without a result
  exits with 3 when retrying later may succeed (network, host error, rate limit)
  and 1 otherwise, so schedulers can tell retries from configuration errors.
  With `--json` or `--yaml` it prints only an error object with category,
  retry flag and message, never a partial score.
