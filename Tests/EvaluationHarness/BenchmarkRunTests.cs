using EnigmaLogic.Services;

namespace Tests.EvaluationHarness;

/// <summary>
/// Measured benchmark runs: every model gets the same 10 messages
/// (5 standard GT cases + 5 long EXT cases). Results go to the CSV.
/// </summary>
[TestClass]
public class BenchmarkRunTests
{
    private static IReadOnlyList<GroundTruthCase> TenMessages()
    {
        var suite = new List<GroundTruthCase>(GroundTruthDatasetGenerator.CreateStandardBenchmarkSuite());
        suite.AddRange(ClaudeEvaluationTests.CreateLongMessageSuite());
        return suite;
    }

    private static Task RunAsync(IEnigmaCrackCandidate candidate) =>
        new EnigmaBenchmarkRunner(TenMessages(), edgeCases: []).EvaluateCandidateAsync(candidate);

    [TestMethod] public Task Benchmark_Claude() => RunAsync(new ClaudeCrackCandidate());
    [TestMethod] public Task Benchmark_ChatGPT() => RunAsync(new ChatGptCrackCandidate(new EnigmaPredictChatGPTService()));
    [TestMethod] public Task Benchmark_Gemini() => RunAsync(new GeminiCrackCandidate());
    [TestMethod] public Task Benchmark_Grok() => RunAsync(new GrokCrackCandidate());
    [TestMethod] public Task Benchmark_DeepSeek() => RunAsync(new DeepSeekCrackCandidate());
}