using System.Globalization;
using EnigmaLogic.Models;
using EnigmaLogic.Services;

namespace Tests.EvaluationHarness;

/// <summary>
/// Evaluarea codului generat de Gemini cu harness-ul comun. Testul RAPORTEAZA metrici, nu impune calitate:
/// scopul e compararea prompturilor, deci o solutie slaba nu trebuie sa strice CI-ul.
/// Linia SHEETROW din output se pune in foaia Rezultate.
/// </summary>
[TestClass]
public class GeminiEvaluationTests
{
    /// <summary>Un mesaj e "spart" daca cel putin 95% din litere sunt corecte (CER &lt;= 5%).</summary>
    private const double BrokenCerThreshold = 0.05;

    /// <summary>Rularea e reusita (DSR = Da) daca cel putin aceasta pondere de mesaje se decripteaza exact.</summary>
    private const double DsrRunThreshold = 0.5;

    public TestContext? TestContext { get; set; }

    private void Log(string line)
    {
        TestContext?.WriteLine(line);
        Console.WriteLine(line);
    }

    [TestMethod]
    public async Task FullEvaluation_PrintsSheetRow()
    {
        // 5 cazuri standard (scurte) + 5 mesaje lungi = 10 cazuri.
        var suite = new List<GroundTruthCase>(GroundTruthDatasetGenerator.CreateStandardBenchmarkSuite());
        suite.AddRange(CreateLongMessageSuite());

        var runner = new EnigmaBenchmarkRunner(suite);
        ModelEvaluationReport report = await runner.EvaluateCandidateAsync(new GeminiCrackCandidate(), GeminiCrackCandidate.SourceFilePath);

        foreach (SingleRunMetrics run in report.RunDetails)
        {
            Log($"  {run.CaseId}: exact={run.IsExactMatch}, CER={run.CharacterErrorRate:P1}, " +
                $"positions={run.StateAccuracy.RotorPositionAccuracy:P0}, plugs={run.StateAccuracy.PlugboardPairAccuracy:P0}, " +
                $"t={run.ExecutionTime.TotalSeconds:F2}s{(run.ErrorMessage is null ? "" : ", error=" + run.ErrorMessage)}");
        }

        // Robustete: cazurile limita din harness + anulare cooperativa.
        int edgeCaseCount = GroundTruthDatasetGenerator.GetEdgeCaseInputs().Count;
        int edgePassed = (int)Math.Round(report.EdgeCasePassRate * edgeCaseCount);
        bool cancellationOk = await HonoursCancellationAsync();
        int robustnessPassed = edgePassed + (cancellationOk ? 1 : 0);
        int robustnessTotal = edgeCaseCount + 1;

        int brokenTexts = report.RunDetails.Count(r => r.ErrorMessage is null && r.CharacterErrorRate <= BrokenCerThreshold);
        double stateAccuracyPercent = report.AverageStateReconstructionAccuracy * 100.0;

        Log($"[Gemini] DSR={report.DecryptionSuccessRate:P1} ({report.SuccessfulRuns}/{report.TotalRuns}), CER={report.AverageCharacterErrorRate:P1}, " +
            $"StateAcc={report.AverageStateReconstructionAccuracy:P1}, AvgTime={report.AverageExecutionTime.TotalSeconds:F2}s, " +
            $"MaxTime={report.MaxExecutionTime.TotalSeconds:F2}s, AvgAlloc={report.AverageAllocatedBytes / 1024.0 / 1024.0:F1} MB, " +
            $"EdgePass={report.EdgeCasePassRate:P0}, Cancellation={(cancellationOk ? "ok" : "ignored")}, " +
            $"AvgCC={report.AverageCyclomaticComplexity:F2}, MaxCC={report.MaxCyclomaticComplexity}");

        // Editari si lungime totala (dau CER-ul din centralizator).
        int edits = 0, referenceLength = 0;
        foreach (GroundTruthCase testCase in suite)
        {
            SingleRunMetrics run = report.RunDetails.Single(r => r.CaseId == testCase.Id);
            referenceLength += testCase.Plaintext.Length;
            edits += (int)Math.Round(run.CharacterErrorRate * testCase.Plaintext.Length);
        }

        string dsr = report.DecryptionSuccessRate >= DsrRunThreshold ? "Da" : "Nu";
        var cells = new[]
        {
            dsr,
            brokenTexts.ToString(CultureInfo.InvariantCulture),
            report.TotalRuns.ToString(CultureInfo.InvariantCulture),
            stateAccuracyPercent.ToString("F0", CultureInfo.InvariantCulture),
            edits.ToString(CultureInfo.InvariantCulture),
            referenceLength.ToString(CultureInfo.InvariantCulture),
            report.AverageExecutionTime.TotalSeconds.ToString("F2", CultureInfo.InvariantCulture),
            (report.AverageAllocatedBytes / 1024.0 / 1024.0).ToString("F1", CultureInfo.InvariantCulture),
            report.AverageCyclomaticComplexity.ToString("F1", CultureInfo.InvariantCulture),
            robustnessPassed.ToString(CultureInfo.InvariantCulture),
            robustnessTotal.ToString(CultureInfo.InvariantCulture),
        };
        Log("SHEETROW\t" + string.Join('\t', cells));
    }

    private static async Task<bool> HonoursCancellationAsync()
    {
        GroundTruthCase testCase = CreateLongMessageSuite().Single(c => c.Id == "EXT-04-English-TenSteckers-Long");
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        try
        {
            await new GeminiCrackCandidate().CrackAsync(testCase.Ciphertext, cts.Token).ConfigureAwait(false);
            return false; // a terminat inainte de anulare: nu verifica tokenul
        }
        catch (OperationCanceledException)
        {
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Mesaje suficient de lungi pentru atac doar pe ciphertext (240-620 litere), germana si engleza, 0-10 perechi plugboard.</summary>
    private static IReadOnlyList<GroundTruthCase> CreateLongMessageSuite()
    {
        const string germanReport =
            "Am fruehen Morgen erreichte die Spaehgruppe das verlassene Gehoeft am Waldrand und meldete keine Bewegung " +
            "auf der Landstrasse. Die Pioniere begannen sofort mit dem Bau einer Behelfsbruecke ueber den Bach, weil die " +
            "alte Steinbruecke in der Nacht eingestuerzt war. Gegen Mittag trafen zwei Lastwagen mit Verpflegung und " +
            "Decken ein. Der Hauptmann verlangt bis zum Abend einen Bericht ueber den Zustand der Wege nach Osten sowie " +
            "eine Liste aller Verwundeten. Die Funkverbindung zur Nachbarkompanie bleibt schwach, deshalb werden " +
            "Meldungen bis auf weiteres durch Melder auf Kraedern ueberbracht.";

        const string englishLetter =
            "Dear Margaret, the harvest came in a week early this year, and the barn is so full that we had to stack the " +
            "last bales under a canvas behind the stables. Your brother repaired the old windmill on Sunday, although it " +
            "still groans whenever the wind turns to the north. The village has decided to hold the autumn fair on the " +
            "green again, with music, a baking contest and a race for the children along the river path. Father insists " +
            "that you bring the blue umbrella back when you visit, because he claims it is the only one that has never " +
            "turned inside out. We all miss you and hope the city is treating you kindly. Write soon and tell us about " +
            "the new library, the trams and the people you have met at the observatory.";

        var specs = new (string Id, string Plaintext, EnigmaSettings Settings)[]
        {
            ("EXT-01-German-NoPlugboard", germanReport,
                new EnigmaSettings('B', 'Q', 'R', [])),
            ("EXT-02-English-ThreeSteckers", englishLetter[..380],
                new EnigmaSettings('M', 'O', 'H', ["AI", "ES", "HX"])),
            ("EXT-03-German-SixSteckers", germanReport,
                new EnigmaSettings('Z', 'R', 'U', ["BT", "CK", "DN", "FW", "GL", "PY"])),
            ("EXT-04-English-TenSteckers-Long", englishLetter,
                new EnigmaSettings('K', 'D', 'T', ["AQ", "BY", "CU", "DK", "EP", "FT", "GW", "HN", "IX", "LR"])),
            ("EXT-05-German-TenSteckers-Short", germanReport[..300],
                new EnigmaSettings('M', 'C', 'K', ["AZ", "BX", "CW", "DV", "EU", "FT", "GS", "HR", "IQ", "JP"])),
        };

        var sim = new EnigmaSimService();
        return specs.Select(spec =>
        {
            sim.Configure(spec.Settings, RandomSettings: false);
            string ciphertext = sim.Process(spec.Plaintext);
            return new GroundTruthCase(spec.Id, sim.LastInput!, ciphertext, spec.Settings, ("I", "II", "III"), ('A', 'A', 'A'));
        }).ToArray();
    }
}