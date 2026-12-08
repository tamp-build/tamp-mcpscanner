using Xunit;

namespace Tamp.McpScanner.Tests;

/// <summary>
/// The command line mcp-scanner actually accepts (#9) and where each endpoint goes (#8).
/// </summary>
public class CommandLineTests
{
    private static async Task<CommandPlan> RemotePlan(Action<McpRemoteScanSettings> configure)
    {
        var fake = new FakeMcpScannerProcess(TestData.Load("all_safe.json"));
        await McpScanner.ScanRemote(s => { s.ServerUrl = "https://x/mcp"; configure(s); }, fake).ScanAsync();
        return fake.LastPlan!;
    }

    private static async Task<CommandPlan> StaticPlan(Action<McpStaticScanSettings> configure)
    {
        var fake = new FakeMcpScannerProcess(TestData.Load("all_safe.json"));
        await McpScanner.ScanStatic(s => { s.ToolsPath = "tools.json"; configure(s); }, fake).ScanAsync();
        return fake.LastPlan!;
    }

    [Fact]
    public async Task Top_level_options_come_before_the_subcommand()
    {
        var plan = await StaticPlan(s =>
        {
            s.SeverityFilter = "high";
            s.Stack = McpStack.DotNet;
            s.ApiEndpointUrl = "https://eu.api.example/api/v1";
        });
        var args = plan.Arguments.ToList();
        var sub = args.IndexOf("static");

        Assert.True(sub > 0, "the subcommand must not be first");
        foreach (var option in new[] { "--analyzers", "--severity-filter", "--rules-path", "--endpoint-url", "--format", "--output" })
        {
            var at = args.IndexOf(option);
            Assert.True(at >= 0 && at < sub, $"{option} must come before the subcommand: {string.Join(' ', args)}");
        }
        Assert.Equal(["static", "--tools", "tools.json"], args[sub..]);
    }

    [Fact]
    public async Task Remote_subcommand_arguments_follow_the_subcommand()
    {
        var plan = await RemotePlan(s => s.BearerToken = new Secret("mcp", "tok"));
        var args = plan.Arguments.ToList();
        var sub = args.IndexOf("remote");

        Assert.True(args.IndexOf("--server-url") > sub);
        Assert.True(args.IndexOf("--bearer-token") > sub);
        Assert.True(args.IndexOf("--output") < sub);
    }

    [Fact]
    public async Task Output_format_is_raw_json()
    {
        var args = (await StaticPlan(_ => { })).Arguments.ToList();
        var at = args.IndexOf("--format");
        Assert.True(at >= 0);
        Assert.Equal("raw", args[at + 1]);
    }

    [Fact]
    public async Task Llm_endpoint_goes_to_the_llm_base_url_variable_not_endpoint_url()
    {
        var plan = await RemotePlan(s => s.LlmEndpointUrl = "http://localhost:11434");

        Assert.DoesNotContain("--endpoint-url", plan.Arguments);
        Assert.DoesNotContain("http://localhost:11434", plan.Arguments);
        Assert.Equal("http://localhost:11434", plan.Environment[McpScanSettingsBase.LlmBaseUrlEnvironmentVariable]);
    }

    [Fact]
    public async Task Api_endpoint_goes_to_endpoint_url()
    {
        var plan = await RemotePlan(s => s.ApiEndpointUrl = "https://eu.api.example/api/v1");
        var args = plan.Arguments.ToList();

        var at = args.IndexOf("--endpoint-url");
        Assert.True(at >= 0);
        Assert.Equal("https://eu.api.example/api/v1", args[at + 1]);
        Assert.False(plan.Environment.ContainsKey(McpScanSettingsBase.LlmBaseUrlEnvironmentVariable));
    }

    [Fact]
    public async Task An_empty_analyzer_list_is_marked_as_egressing()
    {
        // No --analyzers means the scanner's own default, api,yara,llm, which egresses.
        var plan = await RemotePlan(s => s.Analyzers.Clear());

        Assert.DoesNotContain("--analyzers", plan.Arguments);
        Assert.Equal(CapabilityTier.SideEffectful, plan.RequiredCapability);
    }
}
