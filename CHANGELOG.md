# Changelog

All notable changes to `Tamp.McpScanner` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-08 - scans work against the real mcp-scanner; keys off the command line

### Security

- **`ApiKey` and `LlmApiKey` are no longer on the scanner's command line** ([#6](https://github.com/tamp-build/tamp-mcpscanner/issues/6)). They were passed as `--api-key` / `--llm-api-key`, so while a scan ran any process on the machine could read them from the process table (`ps`, `/proc/<pid>/cmdline`, Task Manager), even though Tamp's own logs redacted them. They now go through the `MCP_SCANNER_API_KEY` and `MCP_SCANNER_LLM_API_KEY` environment variables. `mcp-scanner`'s flags only copy into those same variables before it reads them, so the scan behaves the same. Both stay registered as secrets, so the environment echo in dry-run output is redacted. If `EnvironmentVariables` also sets either variable, the typed key wins.

### Fixed

- **Every scan failed against the real `mcp-scanner`** ([#9](https://github.com/tamp-build/tamp-mcpscanner/issues/9)). The command line put `--analyzers`, `--severity-filter`, `--rules-path`, `--endpoint-url` and `--output` after the subcommand, but `mcp-scanner` defines them on its top-level parser, so it rejected them (`error: unrecognized arguments`, exit 2) and `McpScanSource` threw. They now come before the subcommand. The unit tests used canned JSON and never ran the real CLI; `RealScannerTests` now do, and CI installs a pinned `mcp-scanner` (4.8.8) on the Ubuntu leg so they can't silently skip there.
- **Output is requested as raw JSON** (`--format raw`). In `static` mode the scanner never writes `--output` and prints to stdout instead, which is only parseable in raw format.
- **`LlmEndpointUrl` now actually points the LLM analyzer at the URL** ([#8](https://github.com/tamp-build/tamp-mcpscanner/issues/8)). It was passed as `--endpoint-url`, which is the *Cisco AI Defense* endpoint, so the README's local-Ollama example sent behavioural analysis to the default provider instead. It now reaches the scanner as `MCP_SCANNER_LLM_BASE_URL`, the only way the scanner accepts it.
- **An empty `Analyzers` list is marked as egressing.** It omits `--analyzers`, and the scanner then runs its own default, `api,yara,llm`; the plan said `Safe`.

### Added

- **`ApiEndpointUrl`** for the Cisco AI Defense endpoint (`--endpoint-url`), and the `LlmBaseUrlEnvironmentVariable` constant.
- **`McpRemoteScanSettings.AddHeader(string name, Secret value)`** for a header that carries a credential (`Authorization`, `X-API-Key`, …). The value is registered for redaction. The plain `Headers` list is never redacted, so it is only for non-sensitive values. `AddHeader(string name, string value)` adds a plain header the same way, and both overloads return the settings so calls chain. `SecretHeaders` lists the secret ones.

### Changed

- **`BearerToken` and secret headers are documented as visible in the process table.** `mcp-scanner` takes them only as `--bearer-token` and `--header` arguments, with no environment or stdin form, so they stay on the command line. The XML docs and README now say so and recommend a short-lived, narrowly scoped token.

## [0.2.0] - 2026-11-20 - .NET 11 in, .NET 8 and .NET 9 out

### Changed

- **Multi-targets `net10.0;net11.0`** instead of `net8.0;net9.0;net10.0` ([ADR 0015](https://github.com/tamp-build/tamp/blob/main/docs/adr/0015-target-framework-strategy.md)). .NET 11 shipped 2026-11-10 and .NET 8 and .NET 9 reached end of support the same day; the rule is to add a TFM the day a release ships and drop one the day Microsoft ends its support. `global.json` pins SDK 11.0.100.

  **If you target `net8.0` or `net9.0`, stay on the previous version** — this one carries no assets your project can resolve.

- **`Tamp.*` pinned to 1.21.0**, which carries a SARIF fix worth knowing about if this project's output is read as evidence: before 1.21.0, a SARIF result whose scanner omitted `level` was read as `none` — the least severe value — instead of the declared `warning`, on every runtime before net11 ([tamp#166](https://github.com/tamp-build/tamp/issues/166)).

- **Publishing moved to nuget.org trusted publishing (OIDC).** The `tamp_nuget_api_key` org secret expired 2026-11-01 along with every other pre-2026-08-17 nuget.org key. The publish job now mints a short-lived key from its own OIDC token, so there is no long-lived credential to rotate or leak.

## [0.1.0] — 2026-11-04

Requires Tamp.Core and Tamp.Sarif 1.17.5 or later (the `logicalLocations` release, [tamp-build/tamp#114](https://github.com/tamp-build/tamp/issues/114)). Tested against 1.17.5 and 1.18.0.

### Added

- Initial release: a Tamp wrapper for Cisco's [`mcp-scanner`](https://github.com/cisco-ai-defense/mcp-scanner), which scans MCP servers for tool poisoning, prompt injection, credential harvesting and related threats. The `mcp-scanner` CLI has to be on the machine that runs the scan; nothing is downloaded.
  - `McpScanner.ScanRemote` (a running server over HTTP/SSE: `ServerUrl`, `BearerToken`, repeatable `Headers`), `ScanStatic` (saved `tools/list`, prompts and resources manifests; air-gapped, no live server) and `ScanConfig` (the servers in an MCP client config file, which covers stdio servers).
  - Each returns an `McpScanSource`, an `IFindingSource`, so `ScanAsync()` slots into the Tamp.Sarif security chain next to the OpenGrep and Trivy sources.
  - Offline analyzers by default: `yara`, `readiness`, `prompt_defense`. No key and no egress. `McpAnalyzer.Llm` (with `LlmEndpointUrl`, e.g. a local Ollama, and `LlmApiKey`) and `McpAnalyzer.Api` (Cisco AI Defense, `ApiKey`) are opt-in, and enabling any of them marks the command `SideEffectful`. The offline default is `Safe`.
  - Bearer tokens and API keys are typed `Secret`s, registered for redaction.
  - `SeverityFilter`, `Executable`, `WorkingDirectory` and environment variables pass through.
  - A non-zero scanner exit with parseable JSON counts as findings, not a failure, because Cisco doesn't document its exit codes. The scan fails only when the scanner produced no parseable output, and the error includes its stderr.
- `CiscoSarifMapper`: a pure JSON→SARIF 2.1.0 normaliser. It accepts a bare array of results or an object that wraps them, and emits one result per item, analyzer and threat, with one rule per analyzer and threat (`MCP-<ANALYZER>-<THREAT>`).
  - Findings are about an advertised tool, prompt or resource, not a file, so each result carries a SARIF `logicalLocation` (`server/item`) and never a synthesised file path. The same identity goes into `partialFingerprints` so dedup across runs stays stable.
  - An analyzer that failed (`error` / `partial`) becomes an informational `level: none` coverage result, so a partial scan never reads as clean.
- Stack-aware YARA rule packs, embedded in the assembly and written to a temp directory for `--rules-path` at scan time, which works the same from a project reference or the nupkg. The temp directory is deleted afterwards.
  - `common`: faithful copies of Cisco's 10 base rules (Apache-2.0, see `NOTICE`).
  - `dotnet`: overlays a .NET-tuned `credential_harvesting` that stops ordinary configuration access (`app.config`, `appsettings.json`, `IConfiguration`, `GetConnectionString`, …) from being flagged. Detection is otherwise unchanged.
  - Select a pack with `Stack = McpStack.Common` / `McpStack.DotNet`, or bring a complete rule directory with `CustomRulesPath`, which wins over `Stack` and is never deleted. TypeScript and Python packs are planned.
  - `StackRules.Materialize`, `MaterializeToTemp` and `PackFiles` are public, for inspecting or reusing a pack.
- `IMcpScannerProcess`: the seam between the source and the scanner process. The default runs it through Tamp's `ProcessRunner`; tests substitute canned scanner JSON.
- [`docs/false-positives.md`](docs/false-positives.md) and [`docs/stack-rules.md`](docs/stack-rules.md). MCP pattern detectors are noisy (about 78% false positives on the pattern layer in a 2026 audit), so this is meant for nightly, non-blocking evidence, not a per-push gate.
- Multi-targets `net8.0;net9.0;net10.0`.
- Package licence is `MIT AND Apache-2.0`: the Tamp code is MIT, and the embedded rule packs stay under Apache-2.0. `NOTICE` ships in the package.
