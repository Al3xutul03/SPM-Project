using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using EnigmaLogic.Models;
using EnigmaLogic.Services.Abstractions;

namespace EnigmaLogic.Services.Cryptography
{
    public sealed class EnigmaPredictGrokService : IEnigmaPredictGrokService
    {
        public sealed record CrackDetails(
            string[] RotorOrder,
            char[] StartPositions,
            IReadOnlyList<string> PlugboardPairs,
            string Plaintext,
            double Score);

        private const int AlphabetSize = 26;
        private const int TotalStarts = 26 * 26 * 26;
        private const int PoolClimb = 1200;
        private const int PoolLanguage = 300;
        private const int MaxPairs = 10;
        private const int ShortClimbMaxPairs = 3;
        private const int ShortClimbMaxLetters = 150;
        private const double MinGainIoc = 1e-4;
        private const double MinGainNgram = 12.0;
        private const int PolishTopM = 5;

        private static readonly string[] RotorNames = { "I", "II", "III", "IV", "V" };
        private static readonly string[] RotorWirings =
        {
            "EKMFLGDQVZNTOWYHXUSPAIBRCJ",
            "AJDKSIRUXBLHWTMCQGZNPYFVOE",
            "BDFHJLCPRTXVZNYEIWGAKMUSQO",
            "ESOVPZJAYQUIRHXLNFTGKDCMWB",
            "VZBRGITYUPSDNHLXAWMJQOFECK"
        };
        private static readonly char[] NotchLetters = { 'Q', 'E', 'V', 'J', 'Z' };
        private static readonly string ReflectorBWiring = "YRUHQSLDPXNGOKMIEBFZCWVJAT";

        private static readonly int[][] Fwd;
        private static readonly int[][] Inv;
        private static readonly int[] Notch;
        private static readonly int[] Reflector;
        private static readonly float[] BigramLog;
        private static readonly float[] TrigramLog;

        private static readonly string EnglishTraining =
            "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG AND THEN RUNS TOWARD THE NEAREST HILL WHERE THE SOLDIERS HAVE ESTABLISHED A TEMPORARY CAMP FOR THE NIGHT THE COMMANDER ISSUED ORDERS TO ADVANCE AT DAWN AND TO SECURE THE BRIDGE BEFORE THE ENEMY COULD REINFORCE THEIR POSITIONS WE RECEIVED THE MESSAGE LATE IN THE EVENING AND IMMEDIATELY BEGAN PREPARATIONS FOR THE OPERATION THE WEATHER WAS CLEAR AND THE MOON PROVIDED ENOUGH LIGHT FOR THE MARCH ACROSS THE OPEN FIELD THE TROOPS MOVED SILENTLY AND REACHED THE OBJECTIVE WITHOUT ALERTING THE GUARDS AFTER THE SUCCESSFUL ASSAULT WE SENT A DETAILED REPORT TO HEADQUARTERS DESCRIBING THE CAPTURED EQUIPMENT AND THE NUMBER OF PRISONERS TAKEN THE FOLLOWING DAY THE UNIT RESTED AND REGROUPED WHILE THE ENGINEERS REPAIRED THE DAMAGED ROAD PERSONAL LETTERS ARRIVED FROM HOME BRINGING NEWS OF FAMILY AND FRIENDS THE MEN SHARED STORIES AROUND THE FIRE AND SANG OLD SONGS FROM THEIR VILLAGES SUPPLIES WERE ADEQUATE AND MORALE REMAINED HIGH DESPITE THE HARDSHIPS OF THE CAMPAIGN THE GENERAL PRAISED THE COURAGE SHOWN DURING THE DIFFICULT CROSSING OF THE RIVER UNDER HEAVY FIRE WE CONTINUE TO MONITOR THE SITUATION AND STAND READY FOR FURTHER INSTRUCTIONS FROM THE HIGH COMMAND THE NEXT PHASE WILL REQUIRE CAREFUL COORDINATION BETWEEN THE INFANTRY AND THE ARTILLERY UNITS STATIONED NEARBY";

        private static readonly string GermanTraining =
            "DER SCHNELLE BRAUNE FUCHS SPRINGT UEBER DEN FAULEN HUND UND LAEUFT DANN ZUM NAECHSTEN HUEGEL WO DIE SOLDATEN EIN VORLAEUFIGES LAGER FUER DIE NACHT ERRICHTET HABEN DER BEFEHLSHABER GAB BEFEHLE ZUM VORMARSCH BEI TAGESANBRUCH UND ZUR SICHERUNG DER BRUECKE BEVOR DER FEIND SEINE STELLUNGEN VERSTAERKEN KONNTE WIR ERHIELTEN DIE NACHRICHT SPAET AM ABEND UND BEGANNEN SOFORT MIT DEN VORBEREITUNGEN FUER DIE OPERATION DAS WETTER WAR KLAR UND DER MOND GAB GENUG LICHT FUER DEN MARSCH UEBER DAS OFFENE FELD DIE TRUPPEN BEWEGTEN SICH STILL UND ERREICHTEN DAS ZIEL OHNE DIE WACHEN ZU ALARMIEREN NACH DEM ERFOLGREICHEN ANGRIFF SENDTEN WIR EINEN AUSFUEHRLICHEN BERICHT AN DAS HAUPTQUARTIER IN DEM DIE ERBEUTETE AUSRUESTUNG UND DIE ANZAHL DER GEFANGENEN BESCHRIEBEN WURDEN AM FOLGENDEN TAG RUHTE SICH DIE EINHEIT AUS UND GRUPPIERTE SICH NEU WAEHREND DIE PIONIERE DIE BESCHAEDIGTE STRASSE REPARIERTEN PERSOENLICHE BRIEFE KAMEN VON ZUHAUSE UND BRACHTEN NACHRICHTEN VON FAMILIE UND FREUNDEN DIE MAENNER ERZAEHLTEN GESCHICHTEN AM FEUER UND SANGEN ALTE LIEDER AUS IHREN DOERFERN DIE VORRAETE WAREN AUSREICHEND UND DIE MORAL BLIEB HOCH TROTZ DER SCHWIERIGKEITEN DES FELDZUGES DER GENERAL LOBTE DEN MUT DER WAEHREND DES SCHWIERIGEN UEBERGANGS DES FLUSSES UNTER SCHWEREM FEUER GEZEIGT WURDE WIR UEBERWACHEN WEITERHIN DIE LAGE UND STEHEN BEREIT FUER WEITERE ANWEISUNGEN VOM OBERKOMMANDO DIE NAECHSTE PHASE WIRD EINE SORGFALTIGE KOORDINATION ZWISCHEN DER INFANTERIE UND DEN ARTILLERIE EINHEITEN ERFORDERN DIE IN DER NAEHE STATIONIERT SIND";

        static EnigmaPredictGrokService()
        {
            Fwd = new int[5][];
            Inv = new int[5][];
            Notch = new int[5];
            for (int r = 0; r < 5; r++)
            {
                Fwd[r] = new int[AlphabetSize];
                Inv[r] = new int[AlphabetSize];
                string w = RotorWirings[r];
                for (int i = 0; i < AlphabetSize; i++)
                {
                    char c = char.ToUpperInvariant(w[i]);
                    if (c < 'A' || c > 'Z') continue;
                    int v = c - 'A';
                    Fwd[r][i] = v;
                    Inv[r][v] = i;
                }
                char n = char.ToUpperInvariant(NotchLetters[r]);
                Notch[r] = (n >= 'A' && n <= 'Z') ? n - 'A' : 0;
            }

            Reflector = new int[AlphabetSize];
            for (int i = 0; i < AlphabetSize; i++)
            {
                char c = char.ToUpperInvariant(ReflectorBWiring[i]);
                Reflector[i] = (c >= 'A' && c <= 'Z') ? c - 'A' : i;
            }

            int[] bigramCounts = new int[AlphabetSize * AlphabetSize];
            int[] trigramCounts = new int[AlphabetSize * AlphabetSize * AlphabetSize];
            long totalBigrams = 0;
            long totalTrigrams = 0;

            void ProcessText(string text)
            {
                int prev1 = -1, prev2 = -1;
                for (int i = 0; i < text.Length; i++)
                {
                    char ch = char.ToUpperInvariant(text[i]);
                    if (ch < 'A' || ch > 'Z')
                    {
                        prev1 = -1;
                        prev2 = -1;
                        continue;
                    }
                    int cur = ch - 'A';
                    if (prev1 >= 0)
                    {
                        bigramCounts[prev1 * AlphabetSize + cur]++;
                        totalBigrams++;
                        if (prev2 >= 0)
                        {
                            trigramCounts[(prev2 * AlphabetSize + prev1) * AlphabetSize + cur]++;
                            totalTrigrams++;
                        }
                    }
                    prev2 = prev1;
                    prev1 = cur;
                }
            }

            ProcessText(EnglishTraining);
            ProcessText(GermanTraining);

            BigramLog = new float[AlphabetSize * AlphabetSize];
            TrigramLog = new float[AlphabetSize * AlphabetSize * AlphabetSize];
            double bigDenom = totalBigrams + 676.0;
            double triDenom = totalTrigrams + 17576.0;
            for (int i = 0; i < BigramLog.Length; i++)
                BigramLog[i] = (float)Math.Log((bigramCounts[i] + 1.0) / bigDenom);
            for (int i = 0; i < TrigramLog.Length; i++)
                TrigramLog[i] = (float)Math.Log((trigramCounts[i] + 1.0) / triDenom);
        }

        public async Task<EnigmaSettings> CrackAsync(string ciphertext, CancellationToken cancellationToken = default)
        {
            var d = await CrackDetailedAsync(ciphertext, cancellationToken).ConfigureAwait(false);
            var pairs = d.PlugboardPairs.ToList();
            return new EnigmaSettings(d.StartPositions[0], d.StartPositions[1], d.StartPositions[2], pairs);
        }

        public Task<CrackDetails> CrackDetailedAsync(string ciphertext, CancellationToken cancellationToken = default)
        {
            return Task.Run(() => CrackCore(ciphertext, cancellationToken), cancellationToken);
        }

        private CrackDetails CrackCore(string ciphertext, CancellationToken token)
        {
            int[] cipher = NormalizeCipher(ciphertext);
            if (cipher.Length < 4)
                throw new ArgumentException("Ciphertext must contain at least 4 letters.");

            int n = cipher.Length;
            var languageScores = new double[TotalStarts];
            var iocScores = new double[TotalStarts];
            var climbedPlugs = new int[TotalStarts][];

            Parallel.For(0, TotalStarts,
                new ParallelOptions { CancellationToken = token },
                () =>
                {
                    var buf = new int[n];
                    var plug = new int[AlphabetSize];
                    var scratch = new int[AlphabetSize];
                    return (buf, plug, scratch);
                },
                (k, state, local) =>
                {
                    token.ThrowIfCancellationRequested();
                    int left = k / 676;
                    int mid = (k / 26) % 26;
                    int right = k % 26;

                    IdentityPlug(local.plug);
                    DecryptInto(cipher, left, mid, right, local.plug, local.buf);
                    languageScores[k] = NgramScore(local.buf, n);

                    IdentityPlug(local.plug);
                    ClimbIoc(cipher, left, mid, right, local.plug, local.scratch, local.buf, Math.Min(n, ShortClimbMaxLetters), ShortClimbMaxPairs, token);
                    DecryptInto(cipher, left, mid, right, local.plug, local.buf);
                    iocScores[k] = IndexOfCoincidence(local.buf, n);
                    climbedPlugs[k] = (int[])local.plug.Clone();

                    return local;
                },
                local => { });

            token.ThrowIfCancellationRequested();

            var climbOrder = Enumerable.Range(0, TotalStarts)
                .OrderByDescending(k => iocScores[k])
                .ThenBy(k => k)
                .Take(PoolClimb)
                .ToArray();

            var langOrder = Enumerable.Range(0, TotalStarts)
                .OrderByDescending(k => languageScores[k])
                .ThenBy(k => k)
                .Take(PoolLanguage)
                .ToArray();

            var poolSet = new HashSet<int>(climbOrder);
            foreach (int k in langOrder) poolSet.Add(k);
            var pool = poolSet.OrderBy(k => k).ToArray();

            var stage3Results = new (int k, double score, int[] plug, string plain)[pool.Length];

            Parallel.For(0, pool.Length,
                new ParallelOptions { CancellationToken = token },
                () =>
                {
                    var buf = new int[n];
                    var plug = new int[AlphabetSize];
                    var scratch = new int[AlphabetSize];
                    return (buf, plug, scratch);
                },
                (idx, state, local) =>
                {
                    token.ThrowIfCancellationRequested();
                    int k = pool[idx];
                    int left = k / 676;
                    int mid = (k / 26) % 26;
                    int right = k % 26;

                    Array.Copy(climbedPlugs[k], local.plug, AlphabetSize);
                    ClimbNgram(cipher, left, mid, right, local.plug, local.scratch, local.buf, MaxPairs, token);
                    DecryptInto(cipher, left, mid, right, local.plug, local.buf);
                    double sc = NgramScore(local.buf, n);
                    string plain = BufferToString(local.buf, n);
                    stage3Results[idx] = (k, sc, (int[])local.plug.Clone(), plain);
                    return local;
                },
                local => { });

            token.ThrowIfCancellationRequested();

            var top = stage3Results
                .OrderByDescending(r => r.score)
                .ThenBy(r => r.k)
                .Take(PolishTopM)
                .ToArray();

            double bestScore = double.NegativeInfinity;
            int bestK = 0;
            int[] bestPlug = null!;
            string bestPlain = string.Empty;

            var bufPolish = new int[n];
            var scratchPolish = new int[AlphabetSize];

            foreach (var cand in top)
            {
                token.ThrowIfCancellationRequested();
                int left = cand.k / 676;
                int mid = (cand.k / 26) % 26;
                int right = cand.k % 26;
                int[] plug = (int[])cand.plug.Clone();
                Polish(cipher, left, mid, right, plug, scratchPolish, bufPolish, token);
                DecryptInto(cipher, left, mid, right, plug, bufPolish);
                double sc = NgramScore(bufPolish, n);
                if (sc > bestScore || (sc == bestScore && cand.k < bestK))
                {
                    bestScore = sc;
                    bestK = cand.k;
                    bestPlug = plug;
                    bestPlain = BufferToString(bufPolish, n);
                }
            }

            char[] starts = new char[3];
            starts[0] = (char)('A' + bestK / 676);
            starts[1] = (char)('A' + (bestK / 26) % 26);
            starts[2] = (char)('A' + bestK % 26);

            var pairs = PlugToPairs(bestPlug);
            return new CrackDetails(
                new[] { "I", "II", "III" },
                starts,
                pairs,
                bestPlain,
                bestScore);
        }

        private static int[] NormalizeCipher(string text)
        {
            if (string.IsNullOrEmpty(text)) return Array.Empty<int>();
            var list = new List<int>(text.Length);
            foreach (char ch in text)
            {
                char u = char.ToUpperInvariant(ch);
                if (u >= 'A' && u <= 'Z') list.Add(u - 'A');
            }
            return list.ToArray();
        }

        private static void IdentityPlug(int[] plug)
        {
            for (int i = 0; i < AlphabetSize; i++) plug[i] = i;
        }

        private static void DecryptInto(int[] cipher, int startL, int startM, int startR, int[] plug, int[] buf)
        {
            int posL = startL;
            int posM = startM;
            int posR = startR;
            int n = cipher.Length;
            for (int i = 0; i < n; i++)
            {
                // step
                if (posM == Notch[1])
                {
                    posL = (posL + 1) % 26;
                    posM = (posM + 1) % 26;
                }
                else if (posR == Notch[2])
                {
                    posM = (posM + 1) % 26;
                }
                posR = (posR + 1) % 26;

                int x = plug[cipher[i]];
                x = RotorForward(2, posR, x);
                x = RotorForward(1, posM, x);
                x = RotorForward(0, posL, x);
                x = Reflector[x];
                x = RotorInverse(0, posL, x);
                x = RotorInverse(1, posM, x);
                x = RotorInverse(2, posR, x);
                buf[i] = plug[x];
            }
        }

        private static int RotorForward(int rotorIdx, int pos, int x)
        {
            int y = (x + pos) % 26;
            y = Fwd[rotorIdx][y];
            return (y - pos + 26) % 26;
        }

        private static int RotorInverse(int rotorIdx, int pos, int x)
        {
            int y = (x + pos) % 26;
            y = Inv[rotorIdx][y];
            return (y - pos + 26) % 26;
        }

        private static double IndexOfCoincidence(int[] buf, int n)
        {
            if (n < 2) return 0.0;
            int[] freq = new int[AlphabetSize];
            for (int i = 0; i < n; i++) freq[buf[i]]++;
            double sum = 0.0;
            for (int i = 0; i < AlphabetSize; i++)
                sum += (double)freq[i] * (freq[i] - 1);
            return sum / (n * (n - 1.0));
        }

        private static double NgramScore(int[] buf, int n)
        {
            if (n < 2) return 0.0;
            double s = 0.0;
            for (int i = 0; i < n - 1; i++)
                s += BigramLog[buf[i] * AlphabetSize + buf[i + 1]];
            for (int i = 0; i < n - 2; i++)
                s += TrigramLog[(buf[i] * AlphabetSize + buf[i + 1]) * AlphabetSize + buf[i + 2]];
            return s;
        }

        private static string BufferToString(int[] buf, int n)
        {
            char[] chars = new char[n];
            for (int i = 0; i < n; i++) chars[i] = (char)('A' + buf[i]);
            return new string(chars);
        }

        private static List<string> PlugToPairs(int[] plug)
        {
            var pairs = new List<string>();
            bool[] seen = new bool[AlphabetSize];
            for (int i = 0; i < AlphabetSize; i++)
            {
                if (seen[i]) continue;
                int j = plug[i];
                if (j > i)
                {
                    pairs.Add(string.Concat((char)('A' + i), (char)('A' + j)));
                    seen[i] = true;
                    seen[j] = true;
                }
            }
            pairs.Sort(StringComparer.Ordinal);
            return pairs;
        }

        private static int CountPairs(int[] plug)
        {
            int c = 0;
            for (int i = 0; i < AlphabetSize; i++)
                if (plug[i] > i) c++;
            return c;
        }

        private static void ApplyMove(int[] plug, int a, int b)
        {
            // unplug current partners of a and b
            int pa = plug[a];
            int pb = plug[b];
            if (pa != a) { plug[pa] = pa; plug[a] = a; }
            if (pb != b) { plug[pb] = pb; plug[b] = b; }
            if (a != b)
            {
                plug[a] = b;
                plug[b] = a;
            }
        }

        private static void ClimbIoc(int[] cipher, int left, int mid, int right, int[] plug, int[] scratch, int[] buf, int maxLen, int maxPairs, CancellationToken token)
        {
            int n = Math.Min(cipher.Length, maxLen);
            while (true)
            {
                token.ThrowIfCancellationRequested();
                DecryptInto(cipher, left, mid, right, plug, buf);
                double baseScore = IndexOfCoincidence(buf, n);
                double bestGain = 0.0;
                int bestA = -1, bestB = -1;

                int pairs = CountPairs(plug);
                for (int a = 0; a < AlphabetSize; a++)
                {
                    for (int b = a + 1; b < AlphabetSize; b++)
                    {
                        Array.Copy(plug, scratch, AlphabetSize);
                        ApplyMove(scratch, a, b);
                        if (CountPairs(scratch) > maxPairs) continue;
                        DecryptInto(cipher, left, mid, right, scratch, buf);
                        double sc = IndexOfCoincidence(buf, n);
                        double gain = sc - baseScore;
                        if (gain > bestGain)
                        {
                            bestGain = gain;
                            bestA = a;
                            bestB = b;
                        }
                    }
                    // also consider pure unplug of a if it is plugged
                    if (plug[a] != a)
                    {
                        Array.Copy(plug, scratch, AlphabetSize);
                        int partner = scratch[a];
                        scratch[a] = a;
                        scratch[partner] = partner;
                        DecryptInto(cipher, left, mid, right, scratch, buf);
                        double sc = IndexOfCoincidence(buf, n);
                        double gain = sc - baseScore;
                        if (gain > bestGain)
                        {
                            bestGain = gain;
                            bestA = a;
                            bestB = a; // sentinel for unplug
                        }
                    }
                }

                if (bestGain < MinGainIoc || bestA < 0) break;
                if (bestA == bestB)
                {
                    int partner = plug[bestA];
                    plug[bestA] = bestA;
                    plug[partner] = partner;
                }
                else
                {
                    ApplyMove(plug, bestA, bestB);
                }
            }
        }

        private static void ClimbNgram(int[] cipher, int left, int mid, int right, int[] plug, int[] scratch, int[] buf, int maxPairs, CancellationToken token)
        {
            int n = cipher.Length;
            while (true)
            {
                token.ThrowIfCancellationRequested();
                DecryptInto(cipher, left, mid, right, plug, buf);
                double baseScore = NgramScore(buf, n);
                double bestGain = 0.0;
                int bestA = -1, bestB = -1;

                for (int a = 0; a < AlphabetSize; a++)
                {
                    for (int b = a + 1; b < AlphabetSize; b++)
                    {
                        Array.Copy(plug, scratch, AlphabetSize);
                        ApplyMove(scratch, a, b);
                        if (CountPairs(scratch) > maxPairs) continue;
                        DecryptInto(cipher, left, mid, right, scratch, buf);
                        double sc = NgramScore(buf, n);
                        double gain = sc - baseScore;
                        if (gain > bestGain)
                        {
                            bestGain = gain;
                            bestA = a;
                            bestB = b;
                        }
                    }
                    if (plug[a] != a)
                    {
                        Array.Copy(plug, scratch, AlphabetSize);
                        int partner = scratch[a];
                        scratch[a] = a;
                        scratch[partner] = partner;
                        DecryptInto(cipher, left, mid, right, scratch, buf);
                        double sc = NgramScore(buf, n);
                        double gain = sc - baseScore;
                        if (gain > bestGain)
                        {
                            bestGain = gain;
                            bestA = a;
                            bestB = a;
                        }
                    }
                }

                if (bestGain < MinGainNgram || bestA < 0) break;
                if (bestA == bestB)
                {
                    int partner = plug[bestA];
                    plug[bestA] = bestA;
                    plug[partner] = partner;
                }
                else
                {
                    ApplyMove(plug, bestA, bestB);
                }
            }
        }

        private static void Polish(int[] cipher, int left, int mid, int right, int[] plug, int[] scratch, int[] buf, CancellationToken token)
        {
            int n = cipher.Length;
            while (true)
            {
                token.ThrowIfCancellationRequested();
                DecryptInto(cipher, left, mid, right, plug, buf);
                double baseScore = NgramScore(buf, n);

                // collect all legal single moves
                var moves = new List<(int a, int b)>();
                for (int a = 0; a < AlphabetSize; a++)
                {
                    for (int b = a + 1; b < AlphabetSize; b++)
                    {
                        Array.Copy(plug, scratch, AlphabetSize);
                        ApplyMove(scratch, a, b);
                        if (CountPairs(scratch) <= MaxPairs)
                            moves.Add((a, b));
                    }
                    if (plug[a] != a)
                        moves.Add((a, a));
                }

                double bestGain = 0.0;
                int bestI = -1, bestJ = -1;

                for (int i = 0; i < moves.Count; i++)
                {
                    var m1 = moves[i];
                    Array.Copy(plug, scratch, AlphabetSize);
                    if (m1.a == m1.b)
                    {
                        int p = scratch[m1.a];
                        scratch[m1.a] = m1.a;
                        scratch[p] = p;
                    }
                    else ApplyMove(scratch, m1.a, m1.b);

                    // letters touched by first move
                    bool[] touched = new bool[AlphabetSize];
                    touched[m1.a] = true;
                    if (m1.a != m1.b) touched[m1.b] = true;
                    if (plug[m1.a] != m1.a) touched[plug[m1.a]] = true;
                    if (m1.a != m1.b && plug[m1.b] != m1.b) touched[plug[m1.b]] = true;

                    for (int j = 0; j < moves.Count; j++)
                    {
                        if (j == i) continue;
                        var m2 = moves[j];
                        if (!touched[m2.a] && (m2.a == m2.b || !touched[m2.b])) continue;

                        int[] temp = (int[])scratch.Clone();
                        if (m2.a == m2.b)
                        {
                            int p = temp[m2.a];
                            temp[m2.a] = m2.a;
                            temp[p] = p;
                        }
                        else ApplyMove(temp, m2.a, m2.b);

                        if (CountPairs(temp) > MaxPairs) continue;
                        DecryptInto(cipher, left, mid, right, temp, buf);
                        double sc = NgramScore(buf, n);
                        double gain = sc - baseScore;
                        if (gain > bestGain)
                        {
                            bestGain = gain;
                            bestI = i;
                            bestJ = j;
                        }
                    }
                }

                if (bestGain < MinGainNgram || bestI < 0) break;

                // apply the two moves
                var first = moves[bestI];
                if (first.a == first.b)
                {
                    int p = plug[first.a];
                    plug[first.a] = first.a;
                    plug[p] = p;
                }
                else ApplyMove(plug, first.a, first.b);

                var second = moves[bestJ];
                if (second.a == second.b)
                {
                    int p = plug[second.a];
                    plug[second.a] = second.a;
                    plug[p] = p;
                }
                else ApplyMove(plug, second.a, second.b);
            }
        }

        public static string Encrypt(string plaintext, int leftR, int midR, int rightR, int startL, int startM, int startR, int[]? plug = null)
        {
            if (string.IsNullOrEmpty(plaintext)) return string.Empty;
            int[] p = NormalizeCipher(plaintext);
            if (p.Length == 0) return string.Empty;

            int[] pl = plug ?? new int[AlphabetSize];
            if (plug == null) IdentityPlug(pl);

            int[] buf = new int[p.Length];
            int posL = startL;
            int posM = startM;
            int posR = startR;

            for (int i = 0; i < p.Length; i++)
            {
                if (posM == Notch[midR])
                {
                    posL = (posL + 1) % 26;
                    posM = (posM + 1) % 26;
                }
                else if (posR == Notch[rightR])
                {
                    posM = (posM + 1) % 26;
                }
                posR = (posR + 1) % 26;

                int x = pl[p[i]];
                x = RotorForwardGeneric(rightR, posR, x);
                x = RotorForwardGeneric(midR, posM, x);
                x = RotorForwardGeneric(leftR, posL, x);
                x = Reflector[x];
                x = RotorInverseGeneric(leftR, posL, x);
                x = RotorInverseGeneric(midR, posM, x);
                x = RotorInverseGeneric(rightR, posR, x);
                buf[i] = pl[x];
            }
            return BufferToString(buf, buf.Length);
        }

        private static int RotorForwardGeneric(int rotorIdx, int pos, int x)
        {
            int y = (x + pos) % 26;
            y = Fwd[rotorIdx][y];
            return (y - pos + 26) % 26;
        }

        private static int RotorInverseGeneric(int rotorIdx, int pos, int x)
        {
            int y = (x + pos) % 26;
            y = Inv[rotorIdx][y];
            return (y - pos + 26) % 26;
        }
    }
}