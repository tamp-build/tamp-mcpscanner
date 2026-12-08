namespace Tamp.McpScanner;

/// <summary>
/// Common settings for every mcp-scanner scan mode. Subclasses add the
/// subcommand verb and its mode-specific target. The default analyzer set is
/// the three offline ones (<see cref="McpAnalyzer.Yara"/>,
/// <see cref="McpAnalyzer.Readiness"/>, <see cref="McpAnalyzer.PromptDefense"/>)
/// — no key, no egress.
/// </summary>
public abstract class McpScanSettingsBase
{
    /// <summary>The mcp-scanner executable (on PATH, or an absolute path). Defaults to <c>mcp-scanner</c>.</summary>
    public string Executable { get; set; } = "mcp-scanner";

    /// <summary>Analyzers to run (<c>--analyzers</c>). Defaults to the offline set.</summary>
    public List<McpAnalyzer> Analyzers { get; } = [McpAnalyzer.Yara, McpAnalyzer.Readiness, McpAnalyzer.PromptDefense];

    /// <summary>Minimum severity to include (<c>--severity-filter</c>), e.g. "high". Null = scanner default.</summary>
    public string? SeverityFilter { get; set; }

    /// <summary>
    /// A tuned per-stack YARA rule pack to use instead of the generic rules.
    /// Mutually complementary with <see cref="CustomRulesPath"/> (which wins if
    /// both are set). See <see cref="McpStack"/> and docs/stack-rules.md.
    /// </summary>
    public McpStack? Stack { get; set; }

    /// <summary>
    /// An explicit custom YARA rules directory (<c>--rules-path</c>), overriding
    /// <see cref="Stack"/>. The directory REPLACES the scanner's built-in rules,
    /// so it must be a complete rule set.
    /// </summary>
    public string? CustomRulesPath { get; set; }

    /// <summary>
    /// Base URL for the LLM analyzer, e.g. a local Ollama URL, which keeps behavioural
    /// analysis on-prem. mcp-scanner has no flag for it: it is passed through the
    /// <c>MCP_SCANNER_LLM_BASE_URL</c> environment variable (<see cref="LlmBaseUrlEnvironmentVariable"/>).
    /// The scanner still requires <see cref="LlmApiKey"/> for a local model; any value works.
    /// </summary>
    public string? LlmEndpointUrl { get; set; }

    /// <summary>
    /// The Cisco AI Defense endpoint for the <see cref="McpAnalyzer.Api"/> analyzer
    /// (<c>--endpoint-url</c>), for a region other than the scanner's default.
    /// Not the LLM's endpoint; that is <see cref="LlmEndpointUrl"/>.
    /// </summary>
    public string? ApiEndpointUrl { get; set; }

    /// <summary>
    /// Key for the LLM analyzer. Only needed when <see cref="McpAnalyzer.Llm"/> is enabled.
    /// Passed to the scanner through the <c>MCP_SCANNER_LLM_API_KEY</c> environment
    /// variable, never on the command line, so it stays out of the OS process table.
    /// </summary>
    public Secret? LlmApiKey { get; set; }

    /// <summary>
    /// Key for the Cisco AI Defense <see cref="McpAnalyzer.Api"/> analyzer. Egresses; opt-in.
    /// Passed to the scanner through the <c>MCP_SCANNER_API_KEY</c> environment
    /// variable, never on the command line, so it stays out of the OS process table.
    /// </summary>
    public Secret? ApiKey { get; set; }

    /// <summary>Working directory for the scanner process.</summary>
    public string? WorkingDirectory { get; set; }

    /// <summary>
    /// Extra environment variables for the scanner process. <see cref="ApiKey"/> and
    /// <see cref="LlmApiKey"/>, when set, win over an entry here for
    /// <see cref="ApiKeyEnvironmentVariable"/> / <see cref="LlmApiKeyEnvironmentVariable"/>.
    /// Values here are not redacted; put keys in the typed <see cref="Secret"/> properties.
    /// </summary>
    public Dictionary<string, string> EnvironmentVariables { get; } = [];

    /// <summary>The environment variable mcp-scanner reads the Cisco AI Defense key from.</summary>
    public const string ApiKeyEnvironmentVariable = "MCP_SCANNER_API_KEY";

    /// <summary>The environment variable mcp-scanner reads the LLM provider key from.</summary>
    public const string LlmApiKeyEnvironmentVariable = "MCP_SCANNER_LLM_API_KEY";

    /// <summary>The environment variable mcp-scanner reads the LLM analyzer's base URL from.</summary>
    public const string LlmBaseUrlEnvironmentVariable = "MCP_SCANNER_LLM_BASE_URL";

    /// <summary>The subcommand verb (e.g. "remote", "static") and its mode-specific arguments.</summary>
    protected abstract IEnumerable<string> BuildSubcommandArguments();

    /// <summary>
    /// A human-meaningful identity for what was scanned (URL, manifest path) —
    /// used as the fallback server in logical-location identity when a result
    /// carries none of its own.
    /// </summary>
    public abstract string ScanTarget { get; }

    /// <summary>The <see cref="Secret"/>s this scan reveals, for the runner's redaction table.</summary>
    internal virtual IEnumerable<Secret> Secrets()
    {
        if (LlmApiKey is not null) yield return LlmApiKey;
        if (ApiKey is not null) yield return ApiKey;
    }

    /// <summary>
    /// Build the full <see cref="CommandPlan"/>. <paramref name="resolvedRulesPath"/>
    /// is the directory the source materialised for <see cref="Stack"/> /
    /// <see cref="CustomRulesPath"/> (null when neither is set);
    /// <paramref name="outputFile"/> is where the scanner writes its JSON.
    /// </summary>
    internal CommandPlan BuildPlan(string? resolvedRulesPath, string outputFile)
    {
        // mcp-scanner defines these options on its top-level parser, so they must come
        // BEFORE the subcommand: after it, argparse rejects them as unrecognized and the
        // scanner exits 2 (#9). The subcommand and its own arguments go last.
        var args = new List<string>();

        if (Analyzers.Count > 0)
        {
            args.Add("--analyzers");
            args.Add(string.Join(",", Analyzers.Select(a => a.WireName())));
        }

        if (!string.IsNullOrEmpty(SeverityFilter))
        {
            args.Add("--severity-filter");
            args.Add(SeverityFilter);
        }

        if (!string.IsNullOrEmpty(resolvedRulesPath))
        {
            args.Add("--rules-path");
            args.Add(resolvedRulesPath);
        }

        if (!string.IsNullOrEmpty(ApiEndpointUrl))
        {
            args.Add("--endpoint-url");
            args.Add(ApiEndpointUrl);
        }

        // Keys go through the environment, not argv (#6): argv is readable by every
        // process on the machine. mcp-scanner's --api-key / --llm-api-key flags only
        // copy into these same variables, which its config builder then reads. The
        // values stay in Secrets, so the runner's env echo is redacted too.
        var environment = new Dictionary<string, string>(EnvironmentVariables);
        if (LlmApiKey is not null) environment[LlmApiKeyEnvironmentVariable] = LlmApiKey.Reveal();
        if (ApiKey is not null) environment[ApiKeyEnvironmentVariable] = ApiKey.Reveal();

        // The LLM base URL has no flag; --endpoint-url is the Cisco AI Defense endpoint (#8).
        if (!string.IsNullOrEmpty(LlmEndpointUrl)) environment[LlmBaseUrlEnvironmentVariable] = LlmEndpointUrl;

        // Raw JSON, because some modes (static) never write --output and print the
        // results to stdout instead, which McpScanSource falls back to reading.
        args.Add("--format");
        args.Add("raw");
        args.Add("--output");
        args.Add(outputFile);

        args.AddRange(BuildSubcommandArguments());

        // Any analyzer that reaches a model or vendor service makes this a
        // side-effectful (egressing) command; the offline default stays Safe. An
        // empty list omits --analyzers, and the scanner's own default (api,yara,llm)
        // egresses.
        var egresses = Analyzers.Count == 0
            || Analyzers.Any(a => !a.IsOffline()) || ApiKey is not null || LlmApiKey is not null;

        return new CommandPlan
        {
            Executable = Executable,
            Arguments = args,
            WorkingDirectory = WorkingDirectory,
            Environment = environment,
            Secrets = Secrets().ToList(),
            RequiredCapability = egresses ? CapabilityTier.SideEffectful : CapabilityTier.Safe,
        };
    }
}

/// <summary>Scan a running MCP server over HTTP/SSE (<c>mcp-scanner remote</c>).</summary>
public sealed class McpRemoteScanSettings : McpScanSettingsBase
{
    /// <summary>The MCP server URL (<c>--server-url</c>). Required.</summary>
    public string ServerUrl { get; set; } = "";

    private readonly List<KeyValuePair<string, Secret>> _secretHeaders = [];

    /// <summary>
    /// Bearer token for the server (<c>--bearer-token</c>), typed so Tamp's logs and
    /// dry-run output redact it.
    /// </summary>
    /// <remarks>
    /// <b>This value is on the scanner's command line.</b> mcp-scanner has no
    /// environment variable or stdin form for it, so while the scan runs any process
    /// on the machine that can read the process table (<c>ps</c>,
    /// <c>/proc/&lt;pid&gt;/cmdline</c>, Task Manager) can read the token. Use a
    /// short-lived, narrowly scoped token minted for the scan, especially on a
    /// shared CI runner. The same applies to <see cref="AddHeader(string, Secret)"/>.
    /// </remarks>
    public Secret? BearerToken { get; set; }

    /// <summary>
    /// Extra request headers (<c>--header</c>, repeated), each "Name: value". These are
    /// plain strings and are <b>not</b> redacted anywhere: use them only for
    /// non-sensitive values. For a credential, use <see cref="AddHeader(string, Secret)"/>.
    /// </summary>
    public List<string> Headers { get; } = [];

    /// <summary>
    /// Headers whose value is a <see cref="Secret"/>, added through
    /// <see cref="AddHeader(string, Secret)"/>. Each value is registered for redaction.
    /// </summary>
    public IReadOnlyList<KeyValuePair<string, Secret>> SecretHeaders => _secretHeaders;

    /// <summary>Add a non-sensitive request header. Same as adding <c>"name: value"</c> to <see cref="Headers"/>.</summary>
    /// <returns>This instance, for chaining.</returns>
    public McpRemoteScanSettings AddHeader(string name, string value)
    {
        ValidateHeaderName(name);
        if (value is null) throw new ArgumentNullException(nameof(value));
        Headers.Add($"{name}: {value}");
        return this;
    }

    /// <summary>
    /// Add a request header whose value is a credential (<c>Authorization</c>,
    /// <c>X-API-Key</c>, …). The value is registered in the plan's secrets, so Tamp's
    /// logs and dry-run output redact it.
    /// </summary>
    /// <remarks>
    /// Like <see cref="BearerToken"/>, the header still reaches mcp-scanner as a
    /// <c>--header</c> argument (it has no other way to take one), so it is visible in
    /// the OS process table while the scan runs. Prefer a short-lived token.
    /// </remarks>
    /// <returns>This instance, for chaining.</returns>
    public McpRemoteScanSettings AddHeader(string name, Secret value)
    {
        ValidateHeaderName(name);
        if (value is null) throw new ArgumentNullException(nameof(value));
        _secretHeaders.Add(new KeyValuePair<string, Secret>(name, value));
        return this;
    }

    private static void ValidateHeaderName(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Header name must be non-empty.", nameof(name));
        if (name.Contains(':')) throw new ArgumentException($"Header name '{name}' must not contain ':'.", nameof(name));
    }

    /// <inheritdoc/>
    public override string ScanTarget => ServerUrl;

    internal override IEnumerable<Secret> Secrets()
    {
        foreach (var s in base.Secrets()) yield return s;
        if (BearerToken is not null) yield return BearerToken;
        foreach (var h in _secretHeaders) yield return h.Value;
    }

    protected override IEnumerable<string> BuildSubcommandArguments()
    {
        if (string.IsNullOrEmpty(ServerUrl)) throw new InvalidOperationException("McpRemoteScanSettings.ServerUrl is required.");
        yield return "remote";
        yield return "--server-url";
        yield return ServerUrl;
        if (BearerToken is not null)
        {
            yield return "--bearer-token";
            yield return BearerToken.Reveal();
        }
        foreach (var h in Headers)
        {
            yield return "--header";
            yield return h;
        }
        foreach (var h in _secretHeaders)
        {
            yield return "--header";
            yield return $"{h.Key}: {h.Value.Reveal()}";
        }
    }
}

/// <summary>
/// Scan a pre-generated tool/prompt/resource manifest (<c>mcp-scanner static</c>)
/// — the air-gapped path, and the one that needs no live server (ideal for
/// fixtures and tests). At least one of the three paths must be set.
/// </summary>
public sealed class McpStaticScanSettings : McpScanSettingsBase
{
    /// <summary>Path to a tools manifest JSON (a saved <c>tools/list</c> response). <c>--tools</c>.</summary>
    public string? ToolsPath { get; set; }

    /// <summary>Path to a prompts manifest JSON. <c>--prompts</c>.</summary>
    public string? PromptsPath { get; set; }

    /// <summary>Path to a resources manifest JSON. <c>--resources</c>.</summary>
    public string? ResourcesPath { get; set; }

    /// <inheritdoc/>
    public override string ScanTarget => ToolsPath ?? PromptsPath ?? ResourcesPath ?? "(static)";

    protected override IEnumerable<string> BuildSubcommandArguments()
    {
        if (string.IsNullOrEmpty(ToolsPath) && string.IsNullOrEmpty(PromptsPath) && string.IsNullOrEmpty(ResourcesPath))
            throw new InvalidOperationException("McpStaticScanSettings requires at least one of ToolsPath/PromptsPath/ResourcesPath.");
        yield return "static";
        if (!string.IsNullOrEmpty(ToolsPath)) { yield return "--tools"; yield return ToolsPath; }
        if (!string.IsNullOrEmpty(PromptsPath)) { yield return "--prompts"; yield return PromptsPath; }
        if (!string.IsNullOrEmpty(ResourcesPath)) { yield return "--resources"; yield return ResourcesPath; }
    }
}

/// <summary>
/// Scan the MCP servers declared in a client config file (<c>mcp-scanner
/// --config-path</c>) — covers stdio servers, which Cisco reaches through the
/// config rather than a direct command.
/// </summary>
public sealed class McpConfigScanSettings : McpScanSettingsBase
{
    /// <summary>Path to an MCP client config file (<c>--config-path</c>). Required.</summary>
    public string ConfigPath { get; set; } = "";

    /// <inheritdoc/>
    public override string ScanTarget => ConfigPath;

    protected override IEnumerable<string> BuildSubcommandArguments()
    {
        if (string.IsNullOrEmpty(ConfigPath)) throw new InvalidOperationException("McpConfigScanSettings.ConfigPath is required.");
        yield return "--config-path";
        yield return ConfigPath;
    }
}
