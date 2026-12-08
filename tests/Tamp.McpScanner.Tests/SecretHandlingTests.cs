using Xunit;

namespace Tamp.McpScanner.Tests;

/// <summary>
/// Issue #6: API keys go through the environment, not argv, and secret-valued
/// headers are registered for redaction.
/// </summary>
public class SecretHandlingTests
{
    private const string CiscoKey = "cisco-key-value-123";
    private const string LlmKey = "llm-key-value-456";

    private static async Task<CommandPlan> PlanFor(Action<McpRemoteScanSettings> configure)
    {
        var fake = new FakeMcpScannerProcess(TestData.Load("all_safe.json"));
        await McpScanner.ScanRemote(configure, fake).ScanAsync();
        return fake.LastPlan!;
    }

    private static void BothKeys(McpRemoteScanSettings s)
    {
        s.ServerUrl = "https://x/mcp";
        s.Analyzers.Add(McpAnalyzer.Api);
        s.Analyzers.Add(McpAnalyzer.Llm);
        s.ApiKey = new Secret("cisco", CiscoKey);
        s.LlmApiKey = new Secret("llm", LlmKey);
    }

    [Fact]
    public async Task Api_keys_are_not_on_the_command_line()
    {
        var plan = await PlanFor(BothKeys);

        Assert.DoesNotContain("--api-key", plan.Arguments);
        Assert.DoesNotContain("--llm-api-key", plan.Arguments);
        Assert.DoesNotContain(plan.Arguments, a => a.Contains(CiscoKey) || a.Contains(LlmKey));
    }

    [Fact]
    public async Task Api_keys_are_passed_through_the_environment()
    {
        var plan = await PlanFor(BothKeys);

        Assert.Equal(CiscoKey, plan.Environment["MCP_SCANNER_API_KEY"]);
        Assert.Equal(LlmKey, plan.Environment["MCP_SCANNER_LLM_API_KEY"]);
        Assert.Equal("MCP_SCANNER_API_KEY", McpScanSettingsBase.ApiKeyEnvironmentVariable);
        Assert.Equal("MCP_SCANNER_LLM_API_KEY", McpScanSettingsBase.LlmApiKeyEnvironmentVariable);
    }

    [Fact]
    public async Task Api_keys_are_still_registered_as_secrets()
    {
        var plan = await PlanFor(BothKeys);

        Assert.Contains(plan.Secrets, x => x.Name == "cisco");
        Assert.Contains(plan.Secrets, x => x.Name == "llm");
    }

    [Fact]
    public async Task No_key_means_no_key_variable()
    {
        var plan = await PlanFor(s => s.ServerUrl = "https://x/mcp");

        Assert.False(plan.Environment.ContainsKey("MCP_SCANNER_API_KEY"));
        Assert.False(plan.Environment.ContainsKey("MCP_SCANNER_LLM_API_KEY"));
        Assert.Empty(plan.Secrets);
    }

    [Fact]
    public async Task Typed_key_wins_over_an_EnvironmentVariables_entry_and_other_entries_pass_through()
    {
        var plan = await PlanFor(s =>
        {
            BothKeys(s);
            s.EnvironmentVariables["MCP_SCANNER_API_KEY"] = "stale";
            s.EnvironmentVariables["MCP_SCANNER_LLM_MODEL"] = "ollama/llama3";
        });

        Assert.Equal(CiscoKey, plan.Environment["MCP_SCANNER_API_KEY"]);
        Assert.Equal("ollama/llama3", plan.Environment["MCP_SCANNER_LLM_MODEL"]);
    }

    [Fact]
    public async Task Dry_run_echo_redacts_the_keys_in_the_environment()
    {
        var plan = await PlanFor(BothKeys);
        var table = new RedactionTable();
        table.RegisterAll(plan);
        var sink = new StringWriter();

        ProcessRunner.Print(plan, "McpScan", sourceModule: null, new RedactingTextWriter(sink, table));

        var echoed = sink.ToString();
        Assert.Contains("MCP_SCANNER_API_KEY=", echoed);
        Assert.DoesNotContain(CiscoKey, echoed);
        Assert.DoesNotContain(LlmKey, echoed);
    }

    [Fact]
    public async Task Bearer_token_stays_on_argv_because_upstream_has_no_other_form()
    {
        var token = new Secret("mcp", "bearer-value");
        var plan = await PlanFor(s => { s.ServerUrl = "https://x/mcp"; s.BearerToken = token; });

        var i = plan.Arguments.ToList().IndexOf("--bearer-token");
        Assert.True(i >= 0);
        Assert.Equal("bearer-value", plan.Arguments[i + 1]);
        Assert.Contains(plan.Secrets, x => ReferenceEquals(x, token));
    }

    [Fact]
    public async Task Secret_header_is_passed_and_registered_for_redaction()
    {
        var auth = new Secret("ingress", "Bearer ingress-token-789");
        var plan = await PlanFor(s =>
        {
            s.ServerUrl = "https://x/mcp";
            s.AddHeader("Authorization", auth);
        });

        Assert.Contains("Authorization: Bearer ingress-token-789", plan.Arguments);
        Assert.Contains(plan.Secrets, x => ReferenceEquals(x, auth));

        var table = new RedactionTable();
        table.RegisterAll(plan);
        var sink = new StringWriter();
        ProcessRunner.Print(plan, "McpScan", sourceModule: null, new RedactingTextWriter(sink, table));
        var echoed = sink.ToString();
        Assert.Contains("Authorization: ", echoed);
        Assert.DoesNotContain("ingress-token-789", echoed);
    }

    [Fact]
    public async Task Plain_headers_keep_working_and_are_not_secrets()
    {
        var plan = await PlanFor(s =>
        {
            s.ServerUrl = "https://x/mcp";
            s.Headers.Add("X-Trace: on");
            s.AddHeader("X-Tenant", "acme");
        });

        var headers = plan.Arguments
            .Select((a, i) => (a, i))
            .Where(t => t.a == "--header")
            .Select(t => plan.Arguments[t.i + 1])
            .ToList();
        Assert.Equal(new[] { "X-Trace: on", "X-Tenant: acme" }, headers);
        Assert.Empty(plan.Secrets);
    }

    [Fact]
    public void AddHeader_chains_and_exposes_secret_headers()
    {
        var settings = new McpRemoteScanSettings();
        var key = new Secret("x-api-key", "k");

        var returned = settings.AddHeader("X-Trace", "on").AddHeader("X-API-Key", key);

        Assert.Same(settings, returned);
        var only = Assert.Single(settings.SecretHeaders);
        Assert.Equal("X-API-Key", only.Key);
        Assert.Same(key, only.Value);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("Bad: name")]
    public void AddHeader_rejects_an_invalid_name(string name)
    {
        var settings = new McpRemoteScanSettings();
        Assert.Throws<ArgumentException>(() => settings.AddHeader(name, new Secret("s", "v")));
        Assert.Throws<ArgumentException>(() => settings.AddHeader(name, "v"));
    }
}
