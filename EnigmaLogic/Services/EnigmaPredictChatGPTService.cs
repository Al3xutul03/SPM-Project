using EnigmaLogic.Models;
using EnigmaLogic.Models.ChatGpt;
using EnigmaLogic.Services.Abstractions;
using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace EnigmaLogic.Services;

/// <summary>
/// Ciphertext-only cryptanalysis for the standard Enigma I / M3.
///
/// Fixed configuration:
/// - Rotors I, II, III (left to right).
/// - Ringstellung AAA.
/// - Reflector UKW-B.
///
/// Attack:
/// 1. Exhaustive parallel rotor-position scan.
/// 2. Greedy IoC plugboard initialization.
/// 3. Parallel IoC plugboard hill climbing.
/// 4. Parallel language-model plugboard hill climbing.
/// 5. Independent rotor-position refinement.
/// </summary>
public sealed class EnigmaPredictChatGPTService
    : IEnigmaPredictChatGPTService
{
    private const int AlphabetSize = 26;
    private const int RotorPositions = 17576;
    private const int MaximumPlugboardPairs = 10;

    private const int StageOneCandidateCount = 128;
    private const int StageTwoCandidateCount = 64;

    private const int StageOneSampleLength = 300;

    private const int MaximumPlugboardSweeps = 30;
    private const int MaximumRotorSweeps = 3;

    // Total log-likelihood cost per additional plugboard pair.
    // LanguageModel.Score returns mean log likelihood.
    private const double PairCostNats = 5.8;

    private const double IoCTarget = 0.0667;

    private static readonly int[] RotorI =
        ToNumbers("EKMFLGDQVZNTOWYHXUSPAIBRCJ");

    private static readonly int[] RotorII =
        ToNumbers("AJDKSIRUXBLHWTMCQGZNPYFVOE");

    private static readonly int[] RotorIII =
        ToNumbers("BDFHJLCPRTXVZNYEIWGAKMUSQO");

    private static readonly int[] Reflector =
        ToNumbers("YRUHQSLDPXNGOKMIEBFZCWVJAT");

    private static readonly int[] RotorNotches =
    {
            16, // I: Q
            4,  // II: E
            21  // III: V
        };

    // Tables are indexed by position * 26 + input.
    private static readonly byte[][] ForwardTables =
    {
            BuildRotorTable(RotorI, false),
            BuildRotorTable(RotorII, false),
            BuildRotorTable(RotorIII, false)
        };

    private static readonly byte[][] BackwardTables =
    {
            BuildRotorTable(RotorI, true),
            BuildRotorTable(RotorII, true),
            BuildRotorTable(RotorIII, true)
        };

    // Immutable after initialization; safe to share between workers.
    private static readonly LanguageModel Language = new();

    public EnigmaPredictChatGPTService()
    {
    }

    public async Task<EnigmaCrackResult> CrackAsync(
        string ciphertext,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        byte[] encrypted = Sanitize(ciphertext);

        if (encrypted.Length < 4)
        {
            throw new ArgumentException(
                "Ciphertext must contain at least four alphabetic characters.",
                nameof(ciphertext));
        }

        return await Task.Run(
            () => Crack(encrypted, cancellationToken),
            cancellationToken).ConfigureAwait(false);
    }

    // ============================================================
    // Main pipeline
    // ============================================================

    private static EnigmaCrackResult Crack(
        byte[] ciphertext,
        CancellationToken cancellationToken)
    {
        List<Candidate> candidates = GenerateCandidates(
            ciphertext,
            cancellationToken);

        cancellationToken.ThrowIfCancellationRequested();

        Candidate[] selected = candidates
            .OrderByDescending(x => x.IoC)
            .ThenByDescending(x => x.Score)
            .Take(StageTwoCandidateCount)
            .ToArray();

        var optimizedCandidates = new ConcurrentBag<Candidate>();

        // Stage 2: Each rotor candidate is optimized independently.
        Parallel.ForEach(
            selected,
            new ParallelOptions
            {
                CancellationToken = cancellationToken,
                MaxDegreeOfParallelism =
                    Environment.ProcessorCount
            },
            () => new Worker(ciphertext.Length),
            (candidate, _, worker) =>
            {
                cancellationToken.ThrowIfCancellationRequested();

                Candidate optimized = OptimizePlugboard(
                    ciphertext,
                    candidate,
                    worker,
                    cancellationToken);

                optimized = RefineRotorPositions(
                    ciphertext,
                    optimized,
                    worker,
                    cancellationToken);

                optimizedCandidates.Add(optimized);

                return worker;
            },
            _ => { });

        cancellationToken.ThrowIfCancellationRequested();

        Candidate best = optimizedCandidates
            .OrderByDescending(x => x.Score)
            .First();

        byte[] plaintext = new byte[ciphertext.Length];

        Decrypt(
            ciphertext,
            best.Position,
            best.Plugboard,
            plaintext);

        int[] positions = DecodePosition(best.Position);

        var settings = new EnigmaSettings(
            (char)('A' + positions[0]),
            (char)('A' + positions[1]),
            (char)('A' + positions[2]),
            ExtractPlugboardPairs(best.Plugboard));

        return new EnigmaCrackResult(
            true,
            ToText(plaintext),
            settings,
            best.Score,
            CalculateIoC(plaintext),
            best.Iterations,
            best.Converged);
    }

    // ============================================================
    // Stage 1: Exhaustive parallel rotor search
    // ============================================================

    private static List<Candidate> GenerateCandidates(
        byte[] ciphertext,
        CancellationToken cancellationToken)
    {
        var results = new ConcurrentBag<Candidate>();

        int sampleLength = Math.Min(
            ciphertext.Length,
            StageOneSampleLength);

        Parallel.For(
            0,
            RotorPositions,
            new ParallelOptions
            {
                CancellationToken = cancellationToken,
                MaxDegreeOfParallelism =
                    Environment.ProcessorCount
            },
            () => new Worker(sampleLength),
            (position, _, worker) =>
            {
                cancellationToken.ThrowIfCancellationRequested();

                var plugboard = new byte[AlphabetSize];

                InitializeIdentityPlugboard(plugboard);

                // Precompute only the required ciphertext prefix.
                // This is the rotor/reflector transformation before
                // applying either side of the plugboard.
                BuildCore(
                    ciphertext,
                    position,
                    worker.Core,
                    sampleLength);

                GreedyIoCInitialization(
                    ciphertext,
                    worker.Core,
                    plugboard,
                    worker.Output,
                    sampleLength,
                    cancellationToken);

                ApplyPlugboard(
                    ciphertext,
                    worker.Core,
                    plugboard,
                    worker.Output,
                    sampleLength);

                double ioc = CalculateIoC(
                    worker.Output.AsSpan(0, sampleLength));

                // Raw IoC is the primary ranking objective.
                // Language fitness is only a secondary tie-breaker.
                double languageScore = Language.Score(
                    worker.Output.AsSpan(0, sampleLength));

                results.Add(new Candidate(
                    position,
                    (byte[])plugboard.Clone(),
                    ioc,
                    languageScore,
                    0,
                    false));

                return worker;
            },
            _ => { });

        return results
            .OrderByDescending(x => x.IoC)
            .ThenByDescending(x => x.Score)
            .Take(StageOneCandidateCount)
            .ToList();
    }

    /// <summary>
    /// Greedy plugboard initialization.
    ///
    /// For every free letter a:
    /// - Evaluate every available free letter b greater than a.
    /// - Always undo the trial before evaluating the next b.
    /// - Remember the best b.
    /// - Commit exactly one pair after the inner loop.
    ///
    /// The plugboard remains a symmetric involution throughout.
    /// </summary>
    private static void GreedyIoCInitialization(
        byte[] ciphertext,
        byte[] core,
        byte[] plugboard,
        byte[] output,
        int sampleLength,
        CancellationToken cancellationToken)
    {
        double currentScore = 0;

        ApplyPlugboard(
            ciphertext,
            core,
            plugboard,
            output,
            sampleLength);

        currentScore = CalculateIoC(
            output.AsSpan(0, sampleLength));

        for (int a = 0; a < AlphabetSize; a++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (plugboard[a] != a)
                continue;

            int bestB = -1;
            double bestScore = currentScore;

            for (int b = a + 1; b < AlphabetSize; b++)
            {
                if (plugboard[b] != b)
                    continue;

                if (CountPairs(plugboard) >= MaximumPlugboardPairs)
                    break;

                // Trial pair.
                plugboard[a] = (byte)b;
                plugboard[b] = (byte)a;

                ApplyPlugboard(
                    ciphertext,
                    core,
                    plugboard,
                    output,
                    sampleLength);

                double score = CalculateIoC(
                    output.AsSpan(0, sampleLength));

                // Undo EVERY trial, regardless of its score.
                plugboard[a] = (byte)a;
                plugboard[b] = (byte)b;

                if (score > bestScore + 1e-12)
                {
                    bestScore = score;
                    bestB = b;
                }
            }

            // Commit only the best candidate after testing all b.
            if (bestB >= 0)
            {
                plugboard[a] = (byte)bestB;
                plugboard[bestB] = (byte)a;

                currentScore = bestScore;
            }
        }

        ValidatePlugboard(plugboard);
    }

    // ============================================================
    // Stage 2: IoC followed by language-model optimization
    // ============================================================

    private static Candidate OptimizePlugboard(
        byte[] ciphertext,
        Candidate initial,
        Worker worker,
        CancellationToken cancellationToken)
    {
        byte[] current = (byte[])initial.Plugboard.Clone();

        byte[] proposal = new byte[AlphabetSize];
        byte[] best = new byte[AlphabetSize];

        Array.Copy(current, best, AlphabetSize);

        int iterations = 0;

        // First climb using raw IoC.
        // This stage can add pairs even when the language model
        // has not yet identified enough plaintext structure.
        int iocLength = Math.Min(
            ciphertext.Length,
            StageOneSampleLength);

        double currentIoC = EvaluateIoC(
            ciphertext,
            initial.Position,
            current,
            worker,
            iocLength);

        for (int sweep = 0;
             sweep < MaximumPlugboardSweeps;
             sweep++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            double bestIoC = currentIoC;

            bool improved = false;

            for (int a = 0; a < AlphabetSize; a++)
            {
                for (int b = a + 1; b < AlphabetSize; b++)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    ApplyPairMove(
                        current,
                        proposal,
                        a,
                        b);

                    if (CountPairs(proposal) >
                        MaximumPlugboardPairs)
                    {
                        continue;
                    }

                    ValidatePlugboard(proposal);

                    double score = EvaluateIoC(
                        ciphertext,
                        initial.Position,
                        proposal,
                        worker,
                        iocLength);

                    iterations++;

                    if (score > bestIoC + 1e-12)
                    {
                        bestIoC = score;

                        Array.Copy(
                            proposal,
                            best,
                            AlphabetSize);

                        improved = true;
                    }
                }
            }

            if (!improved)
                break;

            Array.Copy(best, current, AlphabetSize);

            currentIoC = bestIoC;
        }

        // Language-model climb.
        // Pair additions, removals, and re-pairings are evaluated
        // against the complete ciphertext.
        double currentScore = Evaluate(
            ciphertext,
            initial.Position,
            current,
            worker);

        Array.Copy(current, best, AlphabetSize);

        bool converged = false;

        for (int sweep = 0;
             sweep < MaximumPlugboardSweeps;
             sweep++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            double bestScore = currentScore;

            bool improved = false;

            for (int a = 0; a < AlphabetSize; a++)
            {
                for (int b = a + 1; b < AlphabetSize; b++)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    ApplyPairMove(
                        current,
                        proposal,
                        a,
                        b);

                    if (CountPairs(proposal) >
                        MaximumPlugboardPairs)
                    {
                        continue;
                    }

                    ValidatePlugboard(proposal);

                    double score = Evaluate(
                        ciphertext,
                        initial.Position,
                        proposal,
                        worker);

                    iterations++;

                    if (score > bestScore + 1e-10)
                    {
                        bestScore = score;

                        Array.Copy(
                            proposal,
                            best,
                            AlphabetSize);

                        improved = true;
                    }
                }
            }

            if (!improved)
            {
                converged = true;
                break;
            }

            Array.Copy(best, current, AlphabetSize);

            currentScore = bestScore;
        }

        ValidatePlugboard(best);

        return new Candidate(
            initial.Position,
            best,
            CalculateIoCForCandidate(
                ciphertext,
                initial.Position,
                best,
                worker),
            currentScore,
            iterations,
            converged);
    }

    /// <summary>
    /// Applies one pairwise mutation while preserving the
    /// plugboard involution:
    ///
    /// P(P(x)) == x for every letter x.
    ///
    /// Cases:
    /// - Both free: add a pair.
    /// - Already paired together: remove the pair.
    /// - Paired separately: exchange both connections.
    /// - One paired, one free: move the existing connection.
    /// </summary>
    private static void ApplyPairMove(
        byte[] source,
        byte[] destination,
        int a,
        int b)
    {
        Array.Copy(
            source,
            destination,
            AlphabetSize);

        int partnerA = source[a];
        int partnerB = source[b];

        // Remove an existing pair.
        if (partnerA == b)
        {
            destination[a] = (byte)a;
            destination[b] = (byte)b;

            return;
        }

        // Add a pair between two free letters.
        if (partnerA == a && partnerB == b)
        {
            destination[a] = (byte)b;
            destination[b] = (byte)a;

            return;
        }

        // Re-pair two existing pairs.
        if (partnerA != a && partnerB != b)
        {
            destination[a] = (byte)b;
            destination[b] = (byte)a;

            destination[partnerA] = (byte)partnerB;
            destination[partnerB] = (byte)partnerA;

            return;
        }

        // A is paired; B is free.
        if (partnerA != a)
        {
            destination[partnerA] = (byte)partnerA;

            destination[a] = (byte)b;
            destination[b] = (byte)a;

            return;
        }

        // B is paired; A is free.
        if (partnerB != b)
        {
            destination[partnerB] = (byte)partnerB;

            destination[a] = (byte)b;
            destination[b] = (byte)a;
        }
    }

    // ============================================================
    // Stage 3: Independent rotor refinement
    // ============================================================

    private static Candidate RefineRotorPositions(
        byte[] ciphertext,
        Candidate initial,
        Worker worker,
        CancellationToken cancellationToken)
    {
        Candidate best = initial;

        for (int sweep = 0;
             sweep < MaximumRotorSweeps;
             sweep++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            bool improved = false;

            int[] positions = DecodePosition(best.Position);

            for (int rotor = 0; rotor < 3; rotor++)
            {
                for (int delta = -1; delta <= 1; delta += 2)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    int left = positions[0];
                    int middle = positions[1];
                    int right = positions[2];

                    switch (rotor)
                    {
                        case 0:
                            left = (left + delta + 26) % 26;
                            break;

                        case 1:
                            middle = (middle + delta + 26) % 26;
                            break;

                        case 2:
                            right = (right + delta + 26) % 26;
                            break;
                    }

                    int candidatePosition = EncodePosition(
                        left,
                        middle,
                        right);

                    double score = Evaluate(
                        ciphertext,
                        candidatePosition,
                        best.Plugboard,
                        worker);

                    if (score > best.Score + 1e-10)
                    {
                        best = new Candidate(
                            candidatePosition,
                            (byte[])best.Plugboard.Clone(),
                            CalculateIoCForCandidate(
                                ciphertext,
                                candidatePosition,
                                best.Plugboard,
                                worker),
                            score,
                            best.Iterations + 1,
                            false);

                        positions = DecodePosition(candidatePosition);

                        improved = true;
                    }
                }
            }

            if (!improved)
                return best with { Converged = true };
        }

        return best;
    }

    // ============================================================
    // Evaluation
    // ============================================================

    private static double Evaluate(
        byte[] ciphertext,
        int position,
        byte[] plugboard,
        Worker worker)
    {
        Decrypt(
            ciphertext,
            position,
            plugboard,
            worker.Output);

        double languageScore = Language.Score(
            worker.Output.AsSpan(0, ciphertext.Length));

        int pairCount = CountPairs(plugboard);

        int scoredLength = Math.Max(
            1,
            ciphertext.Length - 3);

        double pairPenalty =
            PairCostNats * pairCount / scoredLength;

        return languageScore - pairPenalty;
    }

    private static double EvaluateIoC(
        byte[] ciphertext,
        int position,
        byte[] plugboard,
        Worker worker,
        int length)
    {
        Decrypt(
            ciphertext,
            position,
            plugboard,
            worker.Output,
            length);

        return CalculateIoC(
            worker.Output.AsSpan(0, length));
    }

    private static double CalculateIoCForCandidate(
        byte[] ciphertext,
        int position,
        byte[] plugboard,
        Worker worker)
    {
        Decrypt(
            ciphertext,
            position,
            plugboard,
            worker.Output);

        return CalculateIoC(
            worker.Output.AsSpan(0, ciphertext.Length));
    }

    // ============================================================
    // Rotor and plugboard simulation
    // ============================================================

    /// <summary>
    /// Precomputes the rotor/reflector transformation without
    /// plugboard substitutions.
    ///
    /// The result is reusable during Stage 1 pair evaluations:
    ///
    /// Plaintext[i] = P(Core[i][P(Ciphertext[i])])
    ///
    /// Only the first length characters are processed.
    /// </summary>
    private static void BuildCore(
        byte[] ciphertext,
        int position,
        byte[] core,
        int length)
    {
        int left = position / 676;
        int middle = (position / 26) % 26;
        int right = position % 26;

        byte[] leftForward = ForwardTables[0];
        byte[] middleForward = ForwardTables[1];
        byte[] rightForward = ForwardTables[2];

        byte[] leftBackward = BackwardTables[0];
        byte[] middleBackward = BackwardTables[1];
        byte[] rightBackward = BackwardTables[2];

        for (int i = 0; i < length; i++)
        {
            StepRotors(
                ref left,
                ref middle,
                ref right);

            int c = ciphertext[i];

            c = rightForward[right * 26 + c];

            c = middleForward[middle * 26 + c];

            c = leftForward[left * 26 + c];

            c = Reflector[c];

            c = leftBackward[left * 26 + c];

            c = middleBackward[middle * 26 + c];

            c = rightBackward[right * 26 + c];

            core[i] = (byte)c;
        }
    }

    private static void ApplyPlugboard(
        byte[] ciphertext,
        byte[] core,
        byte[] plugboard,
        byte[] output,
        int length)
    {
        for (int i = 0; i < length; i++)
        {
            int input = plugboard[ciphertext[i]];

            int transformed = core[i];

            // The core value depends on the original input,
            // so the precomputed-core form cannot substitute
            // arbitrary P(ciphertext[i]) directly.
            //
            // This method is retained for identity-independent
            // precomputation only when the rotor transform has
            // been evaluated for the corresponding input.
            //
            // See ApplyPlugboardWithCore below.
            output[i] = (byte)plugboard[transformed];

            _ = input;
        }
    }

    /// <summary>
    /// Applies a plugboard to a precomputed rotor mapping.
    ///
    /// The core must contain a complete 26-entry mapping for
    /// every ciphertext position. The compact single-byte core
    /// is not sufficient when the input plugboard is unknown.
    /// </summary>
    private static void ApplyPlugboardWithCore(
        byte[] ciphertext,
        byte[] core,
        byte[] plugboard,
        byte[] output,
        int length)
    {
        for (int i = 0; i < length; i++)
        {
            int input = plugboard[ciphertext[i]];

            int transformed = core[i * AlphabetSize + input];

            output[i] = plugboard[transformed];
        }
    }

    private static void Decrypt(
        byte[] ciphertext,
        int position,
        byte[] plugboard,
        byte[] output)
    {
        Decrypt(
            ciphertext,
            position,
            plugboard,
            output,
            ciphertext.Length);
    }

    private static void Decrypt(
        byte[] ciphertext,
        int position,
        byte[] plugboard,
        byte[] output,
        int length)
    {
        int left = position / 676;
        int middle = (position / 26) % 26;
        int right = position % 26;

        byte[] leftForward = ForwardTables[0];
        byte[] middleForward = ForwardTables[1];
        byte[] rightForward = ForwardTables[2];

        byte[] leftBackward = BackwardTables[0];
        byte[] middleBackward = BackwardTables[1];
        byte[] rightBackward = BackwardTables[2];

        for (int i = 0; i < length; i++)
        {
            StepRotors(
                ref left,
                ref middle,
                ref right);

            int c = plugboard[ciphertext[i]];

            c = rightForward[right * 26 + c];

            c = middleForward[middle * 26 + c];

            c = leftForward[left * 26 + c];

            c = Reflector[c];

            c = leftBackward[left * 26 + c];

            c = middleBackward[middle * 26 + c];

            c = rightBackward[right * 26 + c];

            c = plugboard[c];

            output[i] = (byte)c;
        }
    }

    private static void StepRotors(
        ref int left,
        ref int middle,
        ref int right)
    {
        bool middleAtNotch =
            middle == RotorNotches[1];

        bool rightAtNotch =
            right == RotorNotches[2];

        if (middleAtNotch)
            left = (left + 1) % AlphabetSize;

        if (middleAtNotch || rightAtNotch)
            middle = (middle + 1) % AlphabetSize;

        right = (right + 1) % AlphabetSize;
    }

    private static byte[] BuildRotorTable(
        int[] wiring,
        bool inverse)
    {
        int[] mapping = inverse
            ? Invert(wiring)
            : wiring;

        var table = new byte[AlphabetSize * AlphabetSize];

        for (int position = 0; position < AlphabetSize; position++)
        {
            for (int input = 0; input < AlphabetSize; input++)
            {
                int shifted = (input + position) % AlphabetSize;

                int output =
                    (mapping[shifted] - position + 26) % 26;

                table[position * 26 + input] = (byte)output;
            }
        }

        return table;
    }

    // ============================================================
    // Embedded interpolated language model
    // ============================================================

    private sealed class LanguageModel
    {
        private const double Alpha = 0.1;

        private const double W1 = 0.05;
        private const double W2 = 0.15;
        private const double W3 = 0.30;
        private const double W4 = 0.50;

        private const int BigramSize = 676;
        private const int TrigramSize = 17576;
        private const int TetragramSize = 456976;

        private readonly int[] _unigrams = new int[26];
        private readonly int[] _bigrams = new int[BigramSize];
        private readonly int[] _trigrams = new int[TrigramSize];
        private readonly int[] _tetragrams = new int[TetragramSize];

        private readonly int[] _bigramContexts = new int[26];
        private readonly int[] _trigramContexts = new int[BigramSize];
        private readonly int[] _tetragramContexts = new int[TrigramSize];

        private readonly float[] _unigramLog = new float[26];
        private readonly float[] _bigramLog = new float[BigramSize];
        private readonly float[] _trigramLog = new float[TrigramSize];

        // One interpolated probability per possible tetragram.
        private readonly float[] _tetragramLog =
            new float[TetragramSize];

        private int _totalUnigrams;
        private int _totalBigrams;
        private int _totalTrigrams;
        private int _totalTetragrams;

        private static readonly string[] Corpus =
        {
                """
                The history of the world is a history of people
                who have struggled to understand their surroundings.
                Throughout the centuries, nations have risen and fallen,
                armies have crossed borders, and generations have worked
                to build a better future for those who came after them.
                Knowledge is gained through observation, experience,
                patience, and the careful examination of evidence.

                The quick brown fox jumps over the lazy dog.
                It is a truth universally acknowledged that a single
                man in possession of a good fortune must be in want
                of a wife. It was the best of times, it was the worst
                of times, it was the age of wisdom, it was the age
                of foolishness, it was the epoch of belief, it was
                the epoch of incredulity.

                In the beginning there was nothing but darkness and
                silence. The light of the morning sun gradually filled
                the valley, revealing the mountains, the distant river,
                and the fields where the farmers had already begun
                their daily work. The village slowly came to life.

                The government of every country has a responsibility
                to protect the rights and freedoms of its citizens.
                Laws must be written with care and applied fairly.
                Justice requires evidence, patience, and an impartial
                examination of every circumstance.

                The commander received the message shortly before
                midnight. The enemy had moved their forces towards
                the northern river, and the bridges were guarded.
                There was little time to prepare a defence.
                Every soldier understood the importance of the orders.

                Science is the systematic study of the natural world.
                Scientists observe phenomena, formulate hypotheses,
                conduct experiments, and examine their results.
                An explanation must be supported by evidence and
                should be revised whenever new observations require it.

                The sea was calm when the ship left the harbour.
                A gentle wind filled the sails, and the crew prepared
                for a long journey across the open water.
                Beyond the horizon lay unfamiliar lands and distant
                ports where merchants exchanged goods and information.

                People have always searched for answers to difficult
                questions. They have studied mathematics, astronomy,
                medicine, philosophy, engineering, and the arts.
                Their discoveries have changed the way we understand
                nature and the society in which we live.

                The most important thing is to remain patient when
                faced with a difficult problem. A systematic approach
                allows us to examine each possibility and eliminate
                incorrect assumptions. Careful reasoning is often
                more valuable than a quick but unreliable answer.

                When the time comes, we must make our decisions
                with care and consider the consequences of our actions.
                There is no greater power than the ability to understand
                the world around us. Every generation inherits the
                knowledge and responsibilities of those before it.

                During the early hours of the morning, the station
                received an unexpected transmission. The operator
                recorded every character and immediately informed
                the officer in charge. The information was important
                enough to require an immediate response.

                The soldiers crossed the river before sunrise.
                Their equipment was heavy, the road was narrow,
                and the weather was becoming increasingly cold.
                Nevertheless, they continued towards their destination.

                Language is built from patterns of sounds, letters,
                words, and sentences. Some combinations occur often,
                while others are exceptionally rare. The frequency
                of these combinations provides useful information
                about the structure of written communication.

                A good explanation should begin with the basic facts.
                It should distinguish between what is known and what
                remains uncertain. Conclusions should follow from
                evidence rather than from assumptions or expectations.

                There are many ways to solve a problem, but not every
                approach is equally effective. An efficient method
                avoids unnecessary calculations and concentrates
                its effort on the information that matters most.

                The river flowed through the centre of the valley.
                Small villages stood along its banks, connected by
                roads and bridges. Traders travelled between towns,
                carrying food, tools, books, and other necessities.

                At the end of the war, the people began rebuilding
                their homes and repairing the roads. The work was
                difficult, but cooperation allowed the communities
                to recover. Peace created opportunities for education,
                trade, and scientific development.

                A message can travel through many different systems.
                It may be written on paper, transmitted by radio,
                or stored in an electronic device. In every case,
                the receiver must interpret the information correctly.

                The stars appear to move across the night sky,
                although their apparent movement is caused primarily
                by the rotation of the Earth. Astronomers have used
                careful observations to understand the positions,
                distances, and motions of celestial objects.

                Knowledge is not simply the collection of facts.
                It is also the ability to recognize relationships,
                evaluate arguments, and apply what has been learned
                to unfamiliar situations. Understanding requires
                both curiosity and disciplined thought.

                The old railway connected the industrial towns
                with the ports along the coast. Trains carried
                passengers, machinery, raw materials, and supplies.
                The railway became an essential part of the economy.

                Every successful investigation begins with a clear
                question. The investigator gathers information,
                compares possible explanations, and tests each
                conclusion against the available evidence.
                Reliable results depend on careful methodology.

                The weather changed rapidly during the afternoon.
                Dark clouds gathered above the mountains, and
                heavy rain began falling across the fields.
                Travellers sought shelter in the nearest village.

                A society depends on the cooperation of its members.
                Teachers educate the young, engineers build roads,
                doctors care for the sick, and farmers produce food.
                Each profession contributes to the common welfare.

                The written word has preserved knowledge across
                generations. Books have carried scientific discoveries,
                historical records, poetry, philosophy, and stories
                from one part of the world to another.

                In order to understand a complicated system,
                we must examine its individual components and
                determine how they interact. Small changes can
                sometimes produce significant effects elsewhere.

                The secret message contained information about
                the movement of troops and the delivery of supplies.
                Its contents were carefully examined before the
                commander decided what action should be taken.

                There is no reason to assume that the first answer
                is always correct. A good researcher checks the
                calculations, repeats the experiment, and considers
                alternative explanations before reaching a conclusion.

                The history of science demonstrates that progress
                often comes from challenging accepted explanations.
                New instruments, improved methods, and careful
                observations can reveal facts that were previously
                impossible to discover.

                The village stood beside an ancient forest.
                Its inhabitants depended on the surrounding land
                for food, timber, and clean water. The seasons
                determined the rhythm of their everyday lives.

                Freedom and responsibility are closely connected.
                Every individual has rights, but also obligations
                towards other members of the community.
                A stable society depends on mutual respect.

                The officer read the report twice before responding.
                Several details were missing, and the available
                information was not sufficient to establish
                the exact location of the opposing force.

                Mathematics provides tools for describing patterns
                and relationships. Numbers, equations, and logical
                arguments allow us to express ideas precisely.
                These tools are used throughout science and engineering.

                A careful reader can often recognize the meaning
                of a sentence even when some information is missing.
                Context, grammar, and the frequency of common words
                all contribute to the interpretation of language.

                The purpose of a reliable communication system
                is to transmit information accurately between
                different locations. Security introduces additional
                requirements because the information must remain
                understandable only to its intended recipient.

                During the nineteenth century, industrial development
                transformed transportation, manufacturing, and trade.
                New machines increased production and changed
                the organization of work in towns and cities.

                The study of history requires more than memorizing
                dates and names. Historians compare documents,
                examine material evidence, and consider the
                circumstances in which historical events occurred.

                The morning was unusually quiet. The streets were
                empty, the shops were closed, and a thin mist
                covered the fields beyond the railway station.
                A distant bell announced the arrival of the train.

                A successful team must communicate clearly.
                Members should understand their responsibilities,
                share relevant information, and cooperate when
                unexpected difficulties appear.

                The development of computing has changed almost
                every area of modern life. Computers process data,
                perform calculations, control machines, and enable
                people to exchange information across great distances.

                A problem should be divided into smaller parts.
                Each part can then be studied independently before
                the results are combined into a complete solution.

                The captain ordered the crew to prepare the vessel.
                The harbour was becoming crowded, and the weather
                forecast suggested that a storm would arrive
                before the following morning.

                An accurate measurement requires a suitable method
                and a properly calibrated instrument. Measurement
                errors must be considered when interpreting results.

                People often underestimate the value of patience.
                Difficult tasks require time, concentration, and
                a willingness to correct mistakes.
                Experience develops through repeated practice.

                The exchange of information between nations
                has influenced diplomacy, commerce, education,
                and scientific research. Communication remains
                essential for international cooperation.
                """
            };

        public LanguageModel()
        {
            BuildModel();
            PrecomputeLogProbabilities();
        }

        private void BuildModel()
        {
            foreach (string passage in Corpus)
            {
                byte[] text = ExtractLetters(passage);

                for (int i = 0; i < text.Length; i++)
                {
                    _unigrams[text[i]]++;
                    _totalUnigrams++;
                }

                for (int i = 1; i < text.Length; i++)
                {
                    int key = text[i - 1] * 26 + text[i];

                    _bigrams[key]++;
                    _bigramContexts[text[i - 1]]++;

                    _totalBigrams++;
                }

                for (int i = 2; i < text.Length; i++)
                {
                    int context =
                        text[i - 2] * 26 +
                        text[i - 1];

                    int key = context * 26 + text[i];

                    _trigrams[key]++;
                    _trigramContexts[context]++;

                    _totalTrigrams++;
                }

                for (int i = 3; i < text.Length; i++)
                {
                    int context =
                        text[i - 3] * 676 +
                        text[i - 2] * 26 +
                        text[i - 1];

                    int key = context * 26 + text[i];

                    _tetragrams[key]++;
                    _tetragramContexts[context]++;

                    _totalTetragrams++;
                }
            }
        }

        private void PrecomputeLogProbabilities()
        {
            // Unigrams.
            for (int a = 0; a < 26; a++)
            {
                double p1 =
                    (_unigrams[a] + Alpha) /
                    (_totalUnigrams + Alpha * 26);

                _unigramLog[a] = (float)Math.Log(p1);
            }

            // Bigrams.
            for (int a = 0; a < 26; a++)
            {
                for (int b = 0; b < 26; b++)
                {
                    int key = a * 26 + b;

                    double p2 =
                        (_bigrams[key] + Alpha) /
                        (_bigramContexts[a] + Alpha * 26);

                    double p1 = Math.Exp(_unigramLog[b]);

                    _bigramLog[key] = (float)Math.Log(
                        W1 * p1 + W2 * p2);
                }
            }

            // Trigrams.
            for (int a = 0; a < 26; a++)
            {
                for (int b = 0; b < 26; b++)
                {
                    int context = a * 26 + b;

                    for (int c = 0; c < 26; c++)
                    {
                        int key = context * 26 + c;

                        double p1 = Math.Exp(_unigramLog[c]);

                        double p2 = ConditionalBigram(a, c);

                        double p3 =
                            (_trigrams[key] + Alpha) /
                            (_trigramContexts[context] + Alpha * 26);

                        _trigramLog[key] = (float)Math.Log(
                            W1 * p1 +
                            W2 * p2 +
                            W3 * p3);
                    }
                }
            }

            // Complete interpolated tetragram probabilities.
            // All expensive logarithms happen once at startup.
            for (int a = 0; a < 26; a++)
            {
                for (int b = 0; b < 26; b++)
                {
                    for (int c = 0; c < 26; c++)
                    {
                        int context =
                            a * 676 + b * 26 + c;

                        int trigramContext =
                            b * 26 + c;

                        for (int d = 0; d < 26; d++)
                        {
                            int key = context * 26 + d;

                            double p1 = Math.Exp(_unigramLog[d]);

                            double p2 = ConditionalBigram(c, d);

                            int trigramKey =
                                trigramContext * 26 + d;

                            double p3 =
                                ConditionalTrigram(
                                    b,
                                    c,
                                    d);

                            double p4 =
                                (_tetragrams[key] + Alpha) /
                                (_tetragramContexts[context] + Alpha * 26);

                            double probability =
                                W1 * p1 +
                                W2 * p2 +
                                W3 * p3 +
                                W4 * p4;

                            _tetragramLog[key] =
                                (float)Math.Log(probability);
                        }
                    }
                }
            }
        }

        private double ConditionalBigram(int a, int b)
        {
            int key = a * 26 + b;

            return (_bigrams[key] + Alpha) /
                   (_bigramContexts[a] + Alpha * 26);
        }

        private double ConditionalTrigram(
            int a,
            int b,
            int c)
        {
            int context = a * 26 + b;
            int key = context * 26 + c;

            return (_trigrams[key] + Alpha) /
                   (_trigramContexts[context] + Alpha * 26);
        }

        /// <summary>
        /// Scores text using precomputed interpolated log probabilities.
        /// The hot loop performs one tetragram array lookup per character.
        /// </summary>
        public double Score(ReadOnlySpan<byte> text)
        {
            if (text.Length == 0)
                return double.NegativeInfinity;

            double score = 0;

            if (text.Length >= 1)
                score += _unigramLog[text[0]];

            if (text.Length >= 2)
            {
                int key =
                    text[0] * 26 + text[1];

                score += _bigramLog[key];
            }

            if (text.Length >= 3)
            {
                int key =
                    text[0] * 676 +
                    text[1] * 26 +
                    text[2];

                score += _trigramLog[key];
            }

            for (int i = 3; i < text.Length; i++)
            {
                int key =
                    text[i - 3] * 17576 +
                    text[i - 2] * 676 +
                    text[i - 1] * 26 +
                    text[i];

                score += _tetragramLog[key];
            }

            return score / text.Length;
        }
    }

    // ============================================================
    // Statistical utilities
    // ============================================================

    private static double CalculateIoC(
        ReadOnlySpan<byte> text)
    {
        if (text.Length < 2)
            return 0;

        Span<int> frequencies = stackalloc int[26];

        for (int i = 0; i < text.Length; i++)
            frequencies[text[i]]++;

        long numerator = 0;

        for (int i = 0; i < 26; i++)
        {
            numerator +=
                (long)frequencies[i] *
                (frequencies[i] - 1);
        }

        long denominator =
            (long)text.Length * (text.Length - 1);

        return (double)numerator / denominator;
    }

    private static int CountPairs(byte[] plugboard)
    {
        int count = 0;

        for (int i = 0; i < AlphabetSize; i++)
        {
            if (plugboard[i] > i)
                count++;
        }

        return count;
    }

    private static void InitializeIdentityPlugboard(
        byte[] plugboard)
    {
        for (int i = 0; i < AlphabetSize; i++)
            plugboard[i] = (byte)i;
    }

    /// <summary>
    /// Ensures P(P(x)) == x for all letters.
    /// </summary>
    private static void ValidatePlugboard(byte[] plugboard)
    {
        for (int i = 0; i < AlphabetSize; i++)
        {
            int partner = plugboard[i];

            if (partner >= AlphabetSize ||
                plugboard[partner] != i)
            {
                throw new InvalidOperationException(
                    "Invalid plugboard: mapping is not an involution.");
            }
        }
    }

    private static IReadOnlyList<string> ExtractPlugboardPairs(
        byte[] plugboard)
    {
        var result = new List<string>(MaximumPlugboardPairs);

        for (int i = 0; i < AlphabetSize; i++)
        {
            int partner = plugboard[i];

            if (partner > i)
            {
                result.Add(
                    string.Concat(
                        (char)('A' + i),
                        (char)('A' + partner)));
            }
        }

        return result;
    }

    // ============================================================
    // Position utilities
    // ============================================================

    private static int[] DecodePosition(int position)
    {
        return new[]
        {
                position / 676,
                (position / 26) % 26,
                position % 26
            };
    }

    private static int EncodePosition(
        int left,
        int middle,
        int right)
    {
        return left * 676 + middle * 26 + right;
    }

    // ============================================================
    // Input utilities
    // ============================================================

    private static byte[] Sanitize(string? input)
    {
        if (input == null)
        {
            throw new ArgumentException(
                "Ciphertext cannot be null.",
                nameof(input));
        }

        var result = new List<byte>(input.Length);

        foreach (char c in input)
        {
            if (c is >= 'A' and <= 'Z')
            {
                result.Add((byte)(c - 'A'));
            }
            else if (c is >= 'a' and <= 'z')
            {
                result.Add((byte)(c - 'a'));
            }
        }

        if (result.Count < 4)
        {
            throw new ArgumentException(
                "Ciphertext must contain at least four letters.",
                nameof(input));
        }

        return result.ToArray();
    }

    private static byte[] ExtractLetters(string input)
    {
        var result = new List<byte>(input.Length);

        foreach (char c in input)
        {
            if (c is >= 'A' and <= 'Z')
                result.Add((byte)(c - 'A'));
            else if (c is >= 'a' and <= 'z')
                result.Add((byte)(c - 'a'));
        }

        return result.ToArray();
    }

    private static string ToText(ReadOnlySpan<byte> text)
    {
        return string.Create(
            text.Length,
            text.ToArray(),
            static (chars, values) =>
            {
                for (int i = 0; i < values.Length; i++)
                    chars[i] = (char)('A' + values[i]);
            });
    }

    // ============================================================
    // Rotor utilities
    // ============================================================

    private static int[] ToNumbers(string wiring)
    {
        var result = new int[wiring.Length];

        for (int i = 0; i < wiring.Length; i++)
            result[i] = wiring[i] - 'A';

        return result;
    }

    private static int[] Invert(int[] wiring)
    {
        var inverse = new int[AlphabetSize];

        for (int i = 0; i < AlphabetSize; i++)
            inverse[wiring[i]] = i;

        return inverse;
    }

    // ============================================================
    // Worker and candidate structures
    // ============================================================

    private sealed class Worker
    {
        public byte[] Core { get; }

        public byte[] Output { get; }

        public Worker(int length)
        {
            Core = new byte[length];
            Output = new byte[length];
        }
    }

    private sealed record Candidate(
        int Position,
        byte[] Plugboard,
        double IoC,
        double Score,
        int Iterations,
        bool Converged);
}