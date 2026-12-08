using Xunit;

namespace Tamp.McpScanner.Tests;

/// <summary>
/// Runs the real mcp-scanner CLI. Every other test uses a fake process with canned
/// JSON, which is how a command line the scanner rejects outright went unnoticed (#9).
/// Skipped unless mcp-scanner is on PATH or <c>MCP_SCANNER_EXE</c> names it; CI
/// installs a pinned version on the Ubuntu leg and sets <c>MCP_SCANNER_REQUIRED=1</c>.
/// </summary>
public class RealScannerTests
{
    [RealScannerFact]
    public async Task Static_scan_of_a_poisoned_tool_produces_yara_findings()
    {
        var source = McpScanner.ScanStatic(s =>
        {
            s.Executable = RealScannerFactAttribute.Executable!;
            s.ToolsPath = Path.Combine(AppContext.BaseDirectory, "fixtures", "poisoned_tools_manifest.json");
        });

        var log = await source.ScanAsync();

        var results = log.Runs[0].Results!;
        Assert.NotEmpty(results);
        Assert.Contains(results, r => (r.RuleId ?? "").StartsWith("MCP-YARA-", StringComparison.Ordinal));
        Assert.All(results, r => Assert.Equal("read_file",
            r.Locations![0].LogicalLocations![0].Name));
    }

    [RealScannerFact]
    public async Task Static_scan_with_the_dotnet_stack_pack_runs()
    {
        // --rules-path REPLACES the built-in rules, so a broken pack would surface here.
        var source = McpScanner.ScanStatic(s =>
        {
            s.Executable = RealScannerFactAttribute.Executable!;
            s.Stack = McpStack.DotNet;
            s.ToolsPath = Path.Combine(AppContext.BaseDirectory, "fixtures", "poisoned_tools_manifest.json");
        });

        var log = await source.ScanAsync();

        Assert.Contains(log.Runs[0].Results!, r => (r.RuleId ?? "").StartsWith("MCP-YARA-", StringComparison.Ordinal));
    }
}

/// <summary>A fact that runs only when a real mcp-scanner executable can be found.</summary>
public sealed class RealScannerFactAttribute : FactAttribute
{
    public static readonly string? Executable = Find();

    public RealScannerFactAttribute()
    {
        // MCP_SCANNER_REQUIRED=1 (set in CI where the scanner is installed) turns a
        // missing scanner into a failure instead of a silent skip.
        if (Executable is null && Environment.GetEnvironmentVariable("MCP_SCANNER_REQUIRED") != "1")
            Skip = "mcp-scanner not found (set MCP_SCANNER_EXE or put it on PATH).";
    }

    private static string? Find()
    {
        var fromEnv = Environment.GetEnvironmentVariable("MCP_SCANNER_EXE");
        if (!string.IsNullOrEmpty(fromEnv))
            return File.Exists(fromEnv) ? fromEnv : null;

        var names = OperatingSystem.IsWindows() ? new[] { "mcp-scanner.exe" } : new[] { "mcp-scanner" };
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            if (dir.Length == 0) continue;
            foreach (var name in names)
            {
                var candidate = Path.Combine(dir, name);
                if (File.Exists(candidate)) return candidate;
            }
        }
        return null;
    }
}
