using System.Globalization;
using EnigmaLogic.Models;
using EnigmaLogic.Services.Abstractions;

namespace EnigmaLogic.Services.Cryptography;

/// <summary>
/// Performs ciphertext-only cryptanalysis for Wehrmacht Enigma I messages using
/// index-of-coincidence ranking, greedy plugboard hill-climbing, and simulated annealing.
/// </summary>
public sealed class EnigmaPredictGeminiService : IEnigmaPredictGeminiService
{
    private const string Rotor1Wiring = "EKMFLGDQVZNTOWYHXUSPAIBRCJ";
    private const string Rotor2Wiring = "AJDKSIRUXBLHWTMCQGZNPYFVOE";
    private const string Rotor3Wiring = "BDFHJLCPRTXVZNYEIWGAKMUSQO";
    private const string ReflectorBWiring = "YRUHQSLDPXNGOKMIEBFZCWVJAT";

    private const int Rotor2Notch = 'E' - 'A';
    private const int Rotor3Notch = 'V' - 'A';
    private const int AlphabetSize = 26;
    private const int TotalStartPositions = AlphabetSize * AlphabetSize * AlphabetSize;
    private const int QuadTableSize = AlphabetSize * AlphabetSize * AlphabetSize * AlphabetSize;
    private const int MaxPlugboardPairs = 10;
    private const int LongTextThreshold = 100;

    private const int StageBCandidatesLong = 1500;
    private const int StageBCandidatesShort = 300;
    private const double PlugboardGainThresholdNats = 4.0;
    private const double PairPenaltyNats = 4.0;

    private const int StageCRefineCount = 16;
    private const int StageCRestarts = 24;
    private const int StageCIterationsPerRestart = 45000; // Budget math: Stage A is 17,576 unplugged passes; Stage B max is 1500 * 10 * 325 = 4,875,000 evals; Stage C is 16 * 24 * 45000 = 17,280,000 evals; max total = 22,155,000 full-text evals.
    private const double AnnealingStartTempNats = 3.0;
    private const double AnnealingEndTempNats = 0.1;

    private const string GermanTrainingText =
        "AMMORGENFRUEHBEGANNDERDIENSTINDERKAERNEMITDEMAPPELLAUFDEMGROSSENPLATZVORDENUNTERKUENFTEN" +
        "ALLESOLDATENSTANDENINREIHENUNDGLIEDERNWAEHRENDDIEOFFIZIEREDENBERICHTDERNACHTWACHEPRUEFTEN" +
        "UNDDIETAGESBEFEHLEVERLASENNACHDEMFRUEHSTUECKIMSPEISESAALINGENDIEGRUPPENZUDENUEBUNGENIMGELAENDE" +
        "DASWETTERWARKUEHLUNDKLARDOCHAMHORIZONTZOGENDUNKLEREWOLKENAUFDIEAUFREGENAMNACHMITTAGHINWIESEN" +
        "IMFUNKRAUMARBEITETENDIEFUNKEROHNEPAUSEUMMELDUNGENZUVERSCHLUESSELNZUEMPFANGENUNDANDIEVORGESETZTENSTELLENWEITERZULEITEN" +
        "JEDENACHRICHTMUSSTEGENAUUEBERPRUEFTWERDENDAMITKEINBUCHSTABEVERLORENGINGODERFALSCHUEBERTRAGENWURDE" +
        "WENNDIEVERBINDUNGDURCHSTARKENREGENODERSTOERSIGNALESCHWACHWARWIEDERHOLTENDIEOPERATORENDENSPRUCHMEHRFACHBISDIEBESTAETIGUNGEINTRAF" +
        "DIEKOORDINATENDERSTELLUNGENDIEVERSORGUNGSLAGEUNDDIEMOVEGENDERNACHBAREINHEITENWURDENINKLARELAGENKARTENEINGETRAGEN" +
        "AMNACHMITTAGMARSCHIER TEDIEKOLONNEENTLANGDERLANDSTRASSEDURCHDENDICHTENWALDUNDUEBERDIEALTESTEINBRUECKEAMFLUSS" +
        "DIEFAHRZEUGEFAHRENLANGSAMWEGENDERSCHLAMMIGENWEGEUNDDE RENGENKURVENAMHANG" +
        "INDENDOERFERNWARENDIESTRASSENLEERNURHINTERMANCHENFENSTERNSAHMANMENSCHENDIEVORSICHTIGHINAUSSCHAUTEN" +
        "DERZUGFUEHRERGABDASZEICHENZUMHALTANEINERLICHTUNGWODIEFELDKUECHEBEREITSHEISSESUPPEUNDBROTFUERDIEMANNSCHAFTBEREITHIELT" +
        "ALSDIEDAEMMERUNGEINBRACHWURDENDIEPOSTENANDENZUGAENGENNEUEINGETEILTUNDDIE LICHTERINDENTELTENABGEDUNKELT" +
        "DIENACHTWARSTILLNURDERWINDRAUSCHTEINDENWIPFELNDERTANNENUNDTRUGDENGERUCHVONFEUCHTERERDEUNDHOLZRAUCHUEBERDASLAGER" +
        "IMKOMMANDOSTANDBESPRACHENDIEFUEHRERDIENAECHSTENSCHRITTEFUERDENMORGIGENTAGESANBRUCHWAEHRENDDRAUSSENDIEWACHSAMKEITKEINEMINUTENACHLIESS" +
        "ERSTSPAETINDERNACHTKEHRTERUHEEINALS DIEZWEITEABLOEUNG IHRENDIENSTANTRATUNDDIEERSTESCHICHTZURRUHEGING" +
        "DIEWERKSTATTGRUPPEPRUEFTEDENZUSTANDDERLASTWAGENMOTORRAEDERUNDFUNKGERAETEDAMITAMNAECHSTENMORGENALLEFAHRZEUGE EINSATZBEREITWAREN" +
        "ERSATZTEILEKRAFTSTOFFKANISTERUNDKISTENMITPROVIANTWURDENSORGFALTIGSORTIERTUNDGESICHERTVERLADEN" +
        "DERWERKMEISTERKONTROLLIER TEDENREIFENDRUCKDIEBREMSENUND DIEBATTERIENJEDESEINZELNENWAGENS MITGROSSERSORGFALT" +
        "JEDEKLEINESTOERUNGWURDESOFORTBEHOBENWEILEINAUSFALLUNTERWEGSDIEGANZEBEWEGUNGVERZOEGERNKONNTE" +
        "WAEHRENDDERFELDUEBUNGLERNTENDIEREKRUTENWIEMANSICHIMUNUEBERSICHTLICHENGELAENDEORIENTIERTKOMPASSUNDKARTERICHTIGLIESTUNDSCHUTZDECKUNGNUTZT" +
        "ZUSAMMENARBEITUNDVERTRAUENINDERGRUPPEWARENENTSCHEIDENDWENNDIEAUFGABEUNTERZEITDRUCKGELOESTWERDENMUSSTE" +
        "NACHENDEDERUEBUNGREINIGTENALLEIHRE AUSRUESTUNGPFLEGTENDIEWERKZEUGEUNDKEHRTENINDASQUARTIERZURUECK" +
        "DORTWARTESCHONDASABENDESSENEINKURZERBERICHTUEBERDENTAGUNDSCHLIESSLICHDIEVERDIENTENACHTRUHE" +
        "AMNAECHSTENTAGZOGEINDICHTERNEBELUEBERDIEHUEGELUNDVERDECKTEDIE TALSOHLEVOELLIGVORDENBLICKENDERBEOBACHTER" +
        "DIESPAEHTRUPPSRUECKTENVORSICHTIGVORHIELTENANWEGKREUZUNGENANUNDHORCHTENINDIESTILLEHINEINUMJEDESGERAEUSCHZUERKENNEN" +
        "SOBALDDIESONNEDURCHBRACHUNDDENNEBELAUFLOESTESCHICKTENSIEKURZEMELDUNGENUEBERDIEFREIENSTRASSENUNDDIEZUSTAENDEDERBRUECKENZURUECK" +
        "DIESEFRUEHENHINWEISEHALFENDERFUEHRUNGDABEIDIEMARSCHROUTEANZUPASSENUNDUNNOETIGEWARTEZEITENZUVERMEIDEN" +
        "INDENRUHESTUNDENSCHRIEBENVIELE SOLDATENBRIEFEANIHREFAMILIENINDERHEIMATUNDLASENNACHRICHTENAUSDENDORFZEITUNGEN" +
        "DIEFELDPOSTWARFUERALLEEINEWICHTIGEVERBINDUNGZUMALLTAGAUSSERHALBDESDIENSTESUNDGEBORGENERERINNERUNGEN" +
        "MANERZAEHLTEVOMWETTERVOMESSENVONDENKAMERADENUNDVONDERHOFFNUNGAUF BALDIGERUECKKEHRINEINFRIEDLICHESLEBEN" +
        "DANN FOLGTEDERZAPPFENSTREICHDASLICHTGINGAUSUNDDASLAGER RUHTEBISZUMNAECHSTENSIGNAL";

    private const string EnglishTrainingText =
        "EARLYINTHEMORNINGTHECAMPWOKEWITHTHECALLFORROLLASSEMBLYONTHEOPENSQUAREBEFORETHEBARRACKS" +
        "EVERYSOLDIERSTOODINNEATRANKSWHILEOFFICERSREVIEWEDTHENIGHTGUARDREPORTANDREADTHEORDERSFORTHEDAY" +
        "AFTERBREAKFASTINTHEMESSHALLTHESECTIONSMOVEDOUTTOFIELDTRAININGACROSSTHEHILLS" +
        "THEAIRWASCRISPANUCLEARTHOUGHDARKCLOUDSGATHEREDALONGTHERIDGEANDPROMISEDRAINBYAFTERNOON" +
        "INSIDETHESIGNALTENTOPERATORSWORKEDSTEADILYTOENCIPHERDISPATCHESRECEIVEINCOMINGTRAFFICANDROUTEMESSAGESTOCOMMANDHEADQUARTERS" +
        "EVERYLINEHADTOBECHECKEDCAREFULLYSOMOSINGLELETTERWASDROPPEDORGARBLEDINTRANSMISSION" +
        "WHENSTATICORHEAVYRAINWEAKENEDTHESIGNALOPERATORSREPEATEDTHEMESSAGEUNTILACKNOWLEDGMENTCAMEBACKCLEAR" +
        "POSITIONCOORDINATESSUPPLYSTATUSANDMOVEMENTSOFNEIGHBORINGUNITSWEREENTEREDONTOLARGEFIELDMAPS" +
        "DURINGTHEAFTERNOONTHECOLUMNMARCHEDALONGTHECOUNTRYROADTHROUGHDENSEWOODSANDACROSSTHEOLDSTONEBRIDGEOVERTHERIVER" +
        "TRUCKSMOVEDSLOWLYBECAUSEOFMUDDYTRACKSANDTIGHTBENDS ONTHESLOPE" +
        "VILLAGESALONGTHEROUTEAPPEAREDQUIETWITHONLYOCCASIONALFACESWATCHINGFROMBEHINDWINDOWCURTAINS" +
        "AT AWIDECLEARINGTHELEADER GAVETHEHALTSIGNALWHERETHEFIELDKITCHENALREADYHADHOTSOUPANDBREADREADYFORTHETROOPS" +
        "ASDUSKSETTLEDINSENTRIESATEVERYAPPROACHWERERELIEVEDANDLANTERNSINSIDETHETENTSWERE SHADEDFROMVIEW" +
        "NIGHTBROUGHTSTILLNESSEXCEPTFORWINDMOVINGTHROUGHMINETOPSANDCARRYINGTHESCENTOFDAMPSOILANDWOODSMOKEACROSSTHEGROUNDS" +
        "ATTHECOMMANDPOSTLEADERSPLANNEDTHENEXTMOVESFORDAWNWHILEOUTSIDEVIGILANCENEVER SLACKENEDFORAMOMENT" +
        "ONLYLATEATNIGHTDIDCALMRETURN ASTHESECONDWATCHTOOKOVERANDTHEFIRSTRELIEFTURNEDIN" +
        "MECHANICSINSPECTEDTRUCKSMOTORCYCLESANDRADIOSSO EVERYVEHICLEWOULDBEREADYFORSERVICEATFIRSTLIGHT" +
        "SPAREPARTSFUELCANSANDRATIONCRATESWERESORTEDWITHCAREANDLOADEDSECURELYUNDERCANVAS" +
        "THECHIEFMECHANICCHECKEDTIREPRESSUREBRAKESANDBATTERIESONEACHTRUCKWITHTHOROUGHATTENTION" +
        "ANYSMALLFAULTWASFIXEDRIGHTAWAYBECAUSEABREAKDOWNONTHEROADCOULDDELAYTHEENTIREMOVEMENT" +
        "DURINGFIELDEXERCISESNEWRECRUITSLEARNEDHOWTONAVIGATEBROKENGROUNDREADCOMPASSANDMAPACCURATELYANDUSENATURALCOVER" +
        "TEAMWORKANDTRUSTWITHINTHESQUADMATTEREDMOSTWHENANOBJECTIVEHADTOBECOMPLETEDUNDERTIGHTTIMING" +
        "AFTERTHEEXERCISEENDEDEVERYONECLEANEDGEAROILEDTOOLSANDRETURNEDTOQUARTERS" +
        "SUPPERWAITEDTHEREALONGWITHASHORTDAILYBRIEFINGANDWELLEARNEDREST" +
        "ATDAYBREAKLOWMISTDRIFTEDACROSSTHEVALLEYANDHIDTHESTREAMBEDFROMDISTANTOBSERVERS" +
        "RECONNAISSANCEPATROLSMOVEDFORWARDFORWARDCAUTIOUSLYPAUSINGATCROSSROADSANDLISTENINGCAREFULLYFORANYSOUNDINTHESTILLNESS" +
        "ASSOONASMORNINGSUNBROKEANDCLEAREDTHEFOGTHEYSENTSHORTREPORTSONOPENROADSANDBRIDGECONDITIONSBACKTOBASE" +
        "THOSEEARLYNOTESHELPEDCOMMANDADJUSTTHEMARCHPLANANDAVOIDUNNECESSARYDELAYS" +
        "DURINGQUIETHOURSMANYMENWROTELETTERSHOMETOTHEIRFAMILIESANDREADNEWSSENTFROMTHEIRHOMETOWNS" +
        "MAILFROMHOMELINKEVERYONETOORDINARYLIFEOUTSIDEDUTYANDKEPTFAMILIARMEMORIESALIVE" +
        "THEY WROTEABOUTWEATHERMEALSMATESANDHOPESFORAPEACEFULRETURNBEFORELONG" +
        "THENCAMELIGHTSOUTLAMPSWENTDOWNANDTHERESTCAMPWAITEDUNTILTHENEXTCALL";

    private static readonly byte[] Rotor1Forward = BuildForwardTable(Rotor1Wiring);
    private static readonly byte[] Rotor2Forward = BuildForwardTable(Rotor2Wiring);
    private static readonly byte[] Rotor3Forward = BuildForwardTable(Rotor3Wiring);
    private static readonly byte[] ReflectorBMap = BuildForwardTable(ReflectorBWiring);

    private static readonly byte[] Rotor1Backward = BuildBackwardTable(Rotor1Wiring);
    private static readonly byte[] Rotor2Backward = BuildBackwardTable(Rotor2Wiring);
    private static readonly byte[] Rotor3Backward = BuildBackwardTable(Rotor3Wiring);

    private static readonly double[] GermanQuadLogProb = BuildQuadLogProbTable(GermanTrainingText);
    private static readonly double[] EnglishQuadLogProb = BuildQuadLogProbTable(EnglishTrainingText);

    /// <summary>
    /// Initializes a new instance of the <see cref="EnigmaPredictGeminiService"/> class.
    /// </summary>
    public EnigmaPredictGeminiService()
    {
    }

    /// <summary>
    /// Runs ciphertext-only cryptanalysis on the given ciphertext and returns the most likely Enigma settings.
    /// </summary>
    /// <param name="ciphertext">The ciphertext to analyze.</param>
    /// <param name="cancellationToken">A token to observe while waiting for the task to complete.</param>
    /// <returns>The most likely <see cref="EnigmaSettings"/> for the ciphertext.</returns>
    public Task<EnigmaSettings> CrackAsync(string ciphertext, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        byte[] cipher = ExtractUpperLetters(ciphertext);
        if (cipher.Length < 4)
        {
            throw new ArgumentException("Ciphertext must contain at least four A-Z letters.", nameof(ciphertext));
        }

        return Task.Run(() => RunCryptanalysis(cipher, cancellationToken), cancellationToken);
    }

    /// <summary>
    /// Executes Stages A, B, and C deterministically with cancellation checks.
    /// </summary>
    private static EnigmaSettings RunCryptanalysis(byte[] cipher, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        CandidateScore[] rankedPositions = RankStartPositions(cipher, cancellationToken);
        int keepCount = cipher.Length >= LongTextThreshold
            ? Math.Min(StageBCandidatesLong, rankedPositions.Length)
            : Math.Min(StageBCandidatesShort, rankedPositions.Length);

        StageBResult[] stageBResults = RunStageBGreedy(cipher, rankedPositions, keepCount, cancellationToken);

        int refineCount = Math.Min(StageCRefineCount, stageBResults.Length);
        int[] topIndices = SelectTopCandidateIndices(stageBResults, refineCount);

        StageBResult[] refinedResults = RunStageCRefinement(cipher, stageBResults, topIndices, cancellationToken);

        return SelectBestSettings(stageBResults, refinedResults);
    }

    /// <summary>
    /// Ranks all 17,576 start positions using index of coincidence for long texts or quadgram score for short texts.
    /// </summary>
    private static CandidateScore[] RankStartPositions(byte[] cipher, CancellationToken cancellationToken)
    {
        CandidateScore[] scores = new CandidateScore[TotalStartPositions];
        bool useQuadgrams = cipher.Length < LongTextThreshold;

        ParallelOptions options = new()
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = Environment.ProcessorCount
        };

        try
        {
            Parallel.For(0, TotalStartPositions, options, pos =>
            {
                if ((pos & 255) == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                }

                DecodeStartPosition(pos, 0, 0, out int r1, out int r2, out int r3);
                byte[] unplugged = DecryptUnplugged(cipher, r1, r2, r3);

                double metric = useQuadgrams
                    ? ScoreQuadgramsBestLanguage(unplugged)
                    : ComputeIndexOfCoincidence(unplugged);

                scores[pos] = new CandidateScore(pos, metric);
            });
        }
        catch (AggregateException ex)
        {
            ThrowIfOperationCanceled(ex, cancellationToken);
            throw;
        }

        Array.Sort(scores, CompareCandidateScoreDescThenPosAsc);
        return scores;
    }

    /// <summary>
    /// Runs Stage B greedy plugboard selection in parallel across the kept start positions.
    /// </summary>
    private static StageBResult[] RunStageBGreedy(
        byte[] cipher,
        CandidateScore[] rankedPositions,
        int keepCount,
        CancellationToken cancellationToken)
    {
        StageBResult[] results = new StageBResult[keepCount];
        ParallelOptions options = new()
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = Environment.ProcessorCount
        };

        try
        {
            Parallel.For(0, keepCount, options, idx =>
            {
                cancellationToken.ThrowIfCancellationRequested();

                int startPos = rankedPositions[idx].StartPosition;
                DecodeStartPosition(startPos, 0, 0, out int r1, out int r2, out int r3);

                byte[] rtab = BuildRotorTable(cipher.Length, r1, r2, r3);
                SearchWorkspace workspace = new(cipher.Length);
                GreedySearchPlugboard(cipher, rtab, workspace, cancellationToken);

                double penalised = workspace.BestScore - (PairPenaltyNats * workspace.BestPairCount);
                byte[] bestMap = new byte[AlphabetSize];
                Buffer.BlockCopy(workspace.BestMap, 0, bestMap, 0, AlphabetSize);

                results[idx] = new StageBResult(idx, startPos, penalised, workspace.BestPairCount, bestMap, rtab);
            });
        }
        catch (AggregateException ex)
        {
            ThrowIfOperationCanceled(ex, cancellationToken);
            throw;
        }

        return results;
    }

    /// <summary>
    /// Greedily adds up to 10 plugboard pairs while improving score by more than the gain threshold.
    /// </summary>
    private static void GreedySearchPlugboard(
        byte[] cipher,
        byte[] rtab,
        SearchWorkspace ws,
        CancellationToken cancellationToken)
    {
        ResetIdentityMap(ws.CurrentMap);
        int currentPairs = 0;
        double currentScore = EvaluateMapScore(cipher, rtab, ws.CurrentMap, ws.PlainBuffer);

        ws.BestScore = currentScore;
        ws.BestPairCount = 0;
        Buffer.BlockCopy(ws.CurrentMap, 0, ws.BestMap, 0, AlphabetSize);

        for (int step = 0; step < MaxPlugboardPairs; step++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            int bestA = -1;
            int bestB = -1;
            double bestCandidateScore = currentScore;

            for (int a = 0; a < AlphabetSize; a++)
            {
                if (ws.CurrentMap[a] != a)
                {
                    continue;
                }

                for (int b = a + 1; b < AlphabetSize; b++)
                {
                    if (ws.CurrentMap[b] != b)
                    {
                        continue;
                    }

                    ws.CurrentMap[a] = (byte)b;
                    ws.CurrentMap[b] = (byte)a;

                    double candidateScore = EvaluateMapScore(cipher, rtab, ws.CurrentMap, ws.PlainBuffer);
                    if (candidateScore > bestCandidateScore)
                    {
                        bestCandidateScore = candidateScore;
                        bestA = a;
                        bestB = b;
                    }

                    ws.CurrentMap[a] = (byte)a;
                    ws.CurrentMap[b] = (byte)b;
                }
            }

            double gain = bestCandidateScore - currentScore;
            if (bestA < 0 || gain <= PlugboardGainThresholdNats)
            {
                break;
            }

            ws.CurrentMap[bestA] = (byte)bestB;
            ws.CurrentMap[bestB] = (byte)bestA;
            currentPairs++;
            currentScore = bestCandidateScore;

            ws.BestScore = currentScore;
            ws.BestPairCount = currentPairs;
            Buffer.BlockCopy(ws.CurrentMap, 0, ws.BestMap, 0, AlphabetSize);
        }
    }

    /// <summary>
    /// Selects the indices of the top candidates after Stage B by penalised score then candidate index.
    /// </summary>
    private static int[] SelectTopCandidateIndices(StageBResult[] candidates, int count)
    {
        int[] indices = new int[candidates.Length];
        for (int i = 0; i < candidates.Length; i++)
        {
            indices[i] = i;
        }

        Array.Sort(indices, (i, j) =>
        {
            int cmp = candidates[j].PenalisedScore.CompareTo(candidates[i].PenalisedScore);
            return cmp != 0 ? cmp : candidates[i].CandidateIndex.CompareTo(candidates[j].CandidateIndex);
        });

        int[] top = new int[count];
        Array.Copy(indices, top, count);
        return top;
    }

    /// <summary>
    /// Runs Stage C simulated annealing restarts and final pair pruning on the top Stage B candidates.
    /// </summary>
    private static StageBResult[] RunStageCRefinement(
        byte[] cipher,
        StageBResult[] stageBResults,
        int[] topIndices,
        CancellationToken cancellationToken)
    {
        StageBResult[] refined = new StageBResult[topIndices.Length];
        ParallelOptions options = new()
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = Environment.ProcessorCount
        };

        try
        {
            Parallel.For(0, topIndices.Length, options, slot =>
            {
                cancellationToken.ThrowIfCancellationRequested();

                StageBResult seedCandidate = stageBResults[topIndices[slot]];
                SearchWorkspace ws = new(cipher.Length);
                double globalBestPenalised = seedCandidate.PenalisedScore;
                Buffer.BlockCopy(seedCandidate.PlugboardMap, 0, ws.BestMap, 0, AlphabetSize);

                for (int restart = 0; restart < StageCRestarts; restart++)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    ulong seed = ComputeDeterministicSeed(seedCandidate.StartPosition, restart);
                    DeterministicRng rng = new(seed);

                    Buffer.BlockCopy(seedCandidate.PlugboardMap, 0, ws.CurrentMap, 0, AlphabetSize);
                    double currentPenalised = ComputePenalisedScore(cipher, seedCandidate.RotorTable, ws.CurrentMap, ws.PlainBuffer);

                    double restartBestPenalised = currentPenalised;
                    Buffer.BlockCopy(ws.CurrentMap, 0, ws.RestartBestMap, 0, AlphabetSize);

                    RunAnnealingChain(cipher, seedCandidate.RotorTable, ws, ref rng, ref currentPenalised, ref restartBestPenalised, cancellationToken);

                    if (restartBestPenalised > globalBestPenalised)
                    {
                        globalBestPenalised = restartBestPenalised;
                        Buffer.BlockCopy(ws.RestartBestMap, 0, ws.BestMap, 0, AlphabetSize);
                    }
                }

                PruneRedundantPairs(cipher, seedCandidate.RotorTable, ws, ref globalBestPenalised);

                int pairCount = CountPairsInMap(ws.BestMap);
                byte[] finalMap = new byte[AlphabetSize];
                Buffer.BlockCopy(ws.BestMap, 0, finalMap, 0, AlphabetSize);

                refined[slot] = new StageBResult(
                    seedCandidate.CandidateIndex,
                    seedCandidate.StartPosition,
                    globalBestPenalised,
                    pairCount,
                    finalMap,
                    seedCandidate.RotorTable);
            });
        }
        catch (AggregateException ex)
        {
            ThrowIfOperationCanceled(ex, cancellationToken);
            throw;
        }

        return refined;
    }

    /// <summary>
    /// Executes one simulated annealing chain over fixed iterations without heap allocations.
    /// </summary>
    private static void RunAnnealingChain(
        byte[] cipher,
        byte[] rtab,
        SearchWorkspace ws,
        ref DeterministicRng rng,
        ref double currentPenalised,
        ref double restartBestPenalised,
        CancellationToken cancellationToken)
    {
        double tempRatio = AnnealingEndTempNats / AnnealingStartTempNats;

        for (int iter = 0; iter < StageCIterationsPerRestart; iter++)
        {
            if ((iter & 4095) == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            double progress = StageCIterationsPerRestart > 1
                ? (double)iter / (StageCIterationsPerRestart - 1)
                : 1.0;
            double temp = AnnealingStartTempNats * Math.Pow(tempRatio, progress);

            bool tryUnplug = rng.NextInt(100) < 35;
            if (tryUnplug)
            {
                TryUnplugMove(cipher, rtab, ws, ref rng, ref currentPenalised, ref restartBestPenalised);
            }
            else
            {
                TryConnectMove(cipher, rtab, ws, ref rng, ref currentPenalised, ref restartBestPenalised);
            }
        }
    }

    /// <summary>
    /// Proposes unplugging one active pair in-place and reverts if not accepted.
    /// </summary>
    private static void TryUnplugMove(
        byte[] cipher,
        byte[] rtab,
        SearchWorkspace ws,
        ref DeterministicRng rng,
        ref double currentPenalised,
        ref double restartBestPenalised)
    {
        int pairCount = CollectActivePairs(ws.CurrentMap, ws.PairA, ws.PairB);
        if (pairCount == 0)
        {
            return;
        }

        int pick = rng.NextInt(pairCount);
        int a = ws.PairA[pick];
        int b = ws.PairB[pick];

        ws.CurrentMap[a] = (byte)a;
        ws.CurrentMap[b] = (byte)b;

        double nextPenalised = ComputePenalisedScore(cipher, rtab, ws.CurrentMap, ws.PlainBuffer);
        double delta = nextPenalised - currentPenalised;

        if (ShouldAccept(delta, temp: 0.5, ref rng, nextPenalised, currentPenalised))
        {
            currentPenalised = nextPenalised;
            if (nextPenalised > restartBestPenalised)
            {
                restartBestPenalised = nextPenalised;
                Buffer.BlockCopy(ws.CurrentMap, 0, ws.RestartBestMap, 0, AlphabetSize);
            }
        }
        else
        {
            ws.CurrentMap[a] = (byte)b;
            ws.CurrentMap[b] = (byte)a;
        }
    }

    /// <summary>
    /// Proposes connecting two letters (uncoupling any prior partners) in-place and reverts if rejected.
    /// </summary>
    private static void TryConnectMove(
        byte[] cipher,
        byte[] rtab,
        SearchWorkspace ws,
        ref DeterministicRng rng,
        ref double currentPenalised,
        ref double restartBestPenalised)
    {
        int x = rng.NextInt(AlphabetSize);
        int y = rng.NextInt(AlphabetSize - 1);
        if (y >= x)
        {
            y++;
        }

        if (ws.CurrentMap[x] == y)
        {
            return;
        }

        int oldPartnerX = ws.CurrentMap[x];
        int oldPartnerY = ws.CurrentMap[y];
        int oldPartnerOfOldX = oldPartnerX != x ? ws.CurrentMap[oldPartnerX] : oldPartnerX;
        int oldPartnerOfOldY = oldPartnerY != y ? ws.CurrentMap[oldPartnerY] : oldPartnerY;

        int resultingPairs = CountPairsInMap(ws.CurrentMap);
        if (oldPartnerX != x)
        {
            resultingPairs--;
        }

        if (oldPartnerY != y && oldPartnerY != oldPartnerX)
        {
            resultingPairs--;
        }

        resultingPairs++;
        if (resultingPairs > MaxPlugboardPairs)
        {
            return;
        }

        ApplyConnectionInPlace(ws.CurrentMap, x, y, oldPartnerX, oldPartnerY);

        double nextPenalised = ComputePenalisedScore(cipher, rtab, ws.CurrentMap, ws.PlainBuffer);
        double delta = nextPenalised - currentPenalised;

        if (ShouldAccept(delta, temp: 1.0, ref rng, nextPenalised, currentPenalised))
        {
            currentPenalised = nextPenalised;
            if (nextPenalised > restartBestPenalised)
            {
                restartBestPenalised = nextPenalised;
                Buffer.BlockCopy(ws.CurrentMap, 0, ws.RestartBestMap, 0, AlphabetSize);
            }
        }
        else
        {
            RestoreMapAfterConnect(ws.CurrentMap, x, y, oldPartnerX, oldPartnerY, oldPartnerOfOldX, oldPartnerOfOldY);
        }
    }

    /// <summary>
    /// Applies a connection between letters x and y while clearing any prior partners of x and y.
    /// </summary>
    private static void ApplyConnectionInPlace(byte[] map, int x, int y, int oldPartnerX, int oldPartnerY)
    {
        if (oldPartnerX != x)
        {
            map[oldPartnerX] = (byte)oldPartnerX;
        }

        if (oldPartnerY != y)
        {
            map[oldPartnerY] = (byte)oldPartnerY;
        }

        map[x] = (byte)y;
        map[y] = (byte)x;
    }

    /// <summary>
    /// Restores the plugboard map to its exact state before a rejected connection move.
    /// </summary>
    private static void RestoreMapAfterConnect(
        byte[] map,
        int x,
        int y,
        int oldPartnerX,
        int oldPartnerY,
        int oldPartnerOfOldX,
        int oldPartnerOfOldY)
    {
        map[x] = (byte)oldPartnerX;
        map[y] = (byte)oldPartnerY;

        if (oldPartnerX != x)
        {
            map[oldPartnerX] = (byte)oldPartnerOfOldX;
        }

        if (oldPartnerY != y)
        {
            map[oldPartnerY] = (byte)oldPartnerOfOldY;
        }
    }

    /// <summary>
    /// Evaluates Metropolis-Hastings acceptance for a candidate move.
    /// </summary>
    private static bool ShouldAccept(
        double delta,
        double temp,
        ref DeterministicRng rng,
        double nextScore,
        double currentScore)
    {
        if (nextScore >= currentScore)
        {
            return true;
        }

        if (temp <= 0.0)
        {
            return false;
        }

        double prob = Math.Exp(delta / temp);
        return rng.NextDouble() < prob;
    }

    /// <summary>
    /// Tests removing each remaining plugboard pair once and keeps removal if penalised score does not worsen.
    /// </summary>
    private static void PruneRedundantPairs(
        byte[] cipher,
        byte[] rtab,
        SearchWorkspace ws,
        ref double bestPenalised)
    {
        Buffer.BlockCopy(ws.BestMap, 0, ws.CurrentMap, 0, AlphabetSize);
        double currentPenalised = bestPenalised;

        for (int a = 0; a < AlphabetSize; a++)
        {
            int b = ws.CurrentMap[a];
            if (b <= a)
            {
                continue;
            }

            ws.CurrentMap[a] = (byte)a;
            ws.CurrentMap[b] = (byte)b;

            double candidatePenalised = ComputePenalisedScore(cipher, rtab, ws.CurrentMap, ws.PlainBuffer);
            if (candidatePenalised >= currentPenalised)
            {
                currentPenalised = candidatePenalised;
                bestPenalised = candidatePenalised;
                Buffer.BlockCopy(ws.CurrentMap, 0, ws.BestMap, 0, AlphabetSize);
            }
            else
            {
                ws.CurrentMap[a] = (byte)b;
                ws.CurrentMap[b] = (byte)a;
            }
        }
    }

    /// <summary>
    /// Chooses the best final settings across Stage B and Stage C results by highest score then lowest start position.
    /// </summary>
    private static EnigmaSettings SelectBestSettings(StageBResult[] stageBResults, StageBResult[] refinedResults)
    {
        StageBResult best = stageBResults[0];

        for (int i = 1; i < stageBResults.Length; i++)
        {
            if (IsBetterResult(stageBResults[i], best))
            {
                best = stageBResults[i];
            }
        }

        for (int i = 0; i < refinedResults.Length; i++)
        {
            if (IsBetterResult(refinedResults[i], best))
            {
                best = refinedResults[i];
            }
        }

        DecodeStartPosition(best.StartPosition, 0, 0, out int r1, out int r2, out int r3);
        List<string> pairs = ExtractSortedPairs(best.PlugboardMap);

        return new EnigmaSettings(
            (char)('A' + r1),
            (char)('A' + r2),
            (char)('A' + r3),
            pairs);
    }

    /// <summary>
    /// Returns true if candidate <paramref name="a"/> beats <paramref name="b"/> by higher score or lower start position.
    /// </summary>
    private static bool IsBetterResult(StageBResult a, StageBResult b)
    {
        if (a.PenalisedScore > b.PenalisedScore)
        {
            return true;
        }

        if (a.PenalisedScore < b.PenalisedScore)
        {
            return false;
        }

        return a.StartPosition < b.StartPosition;
    }

    /// <summary>
    /// Extracts active plugboard pairs from a 26-element involution map as sorted two-letter strings.
    /// </summary>
    private static List<string> ExtractSortedPairs(byte[] map)
    {
        List<string> pairs = new(MaxPlugboardPairs);
        for (int a = 0; a < AlphabetSize; a++)
        {
            int b = map[a];
            if (b > a)
            {
                pairs.Add(string.Concat((char)('A' + a), (char)('A' + b)));
            }
        }

        return pairs;
    }

    /// <summary>
    /// Computes the penalised quadgram log-likelihood for a given plugboard map.
    /// </summary>
    private static double ComputePenalisedScore(byte[] cipher, byte[] rtab, byte[] map, byte[] plainBuffer)
    {
        double rawScore = EvaluateMapScore(cipher, rtab, map, plainBuffer);
        int pairCount = CountPairsInMap(map);
        return rawScore - (PairPenaltyNats * pairCount);
    }

    /// <summary>
    /// Applies plugboard P before and after R_i(x) using precomputed Rtab and returns the best language quadgram score.
    /// </summary>
    private static double EvaluateMapScore(byte[] cipher, byte[] rtab, byte[] map, byte[] plainBuffer)
    {
        int n = cipher.Length;
        for (int i = 0; i < n; i++)
        {
            int pIn = map[cipher[i]];
            int afterRotor = rtab[(i * AlphabetSize) + pIn];
            plainBuffer[i] = map[afterRotor];
        }

        return ScoreQuadgramsBestLanguage(plainBuffer);
    }

    /// <summary>
    /// Precomputes Rtab[i * 26 + x] = R_i(x) for every text position i and every letter x (0..25).
    /// </summary>
    private static byte[] BuildRotorTable(int length, int pos1, int pos2, int pos3)
    {
        byte[] rtab = new byte[length * AlphabetSize];
        int p1 = pos1;
        int p2 = pos2;
        int p3 = pos3;

        for (int i = 0; i < length; i++)
        {
            StepRotors(ref p1, ref p2, ref p3);
            int offset = i * AlphabetSize;

            for (int x = 0; x < AlphabetSize; x++)
            {
                rtab[offset + x] = PassThroughRotorsAndReflector(x, p1, p2, p3);
            }
        }

        return rtab;
    }

    /// <summary>
    /// Decrypts the ciphertext with an empty plugboard from the specified start rotor positions.
    /// </summary>
    private static byte[] DecryptUnplugged(byte[] cipher, int pos1, int pos2, int pos3)
    {
        int n = cipher.Length;
        byte[] output = new byte[n];
        int p1 = pos1;
        int p2 = pos2;
        int p3 = pos3;

        for (int i = 0; i < n; i++)
        {
            StepRotors(ref p1, ref p2, ref p3);
            output[i] = PassThroughRotorsAndReflector(cipher[i], p1, p2, p3);
        }

        return output;
    }

    /// <summary>
    /// Steps the rotors according to Wehrmacht Enigma I stepping rules before signal evaluation.
    /// </summary>
    private static void StepRotors(ref int pos1, ref int pos2, ref int pos3)
    {
        if (pos2 == Rotor2Notch)
        {
            pos1 = (pos1 + 1) % AlphabetSize;
            pos2 = (pos2 + 1) % AlphabetSize;
        }
        else if (pos3 == Rotor3Notch)
        {
            pos2 = (pos2 + 1) % AlphabetSize;
        }

        pos3 = (pos3 + 1) % AlphabetSize;
    }

    /// <summary>
    /// Passes signal x (0..25) through right, middle, left rotors, reflector B, and back through left, middle, right rotors.
    /// </summary>
    private static byte PassThroughRotorsAndReflector(int x, int pos1, int pos2, int pos3)
    {
        int s1 = ForwardRotor(Rotor3Forward, pos3, x);
        int s2 = ForwardRotor(Rotor2Forward, pos2, s1);
        int s3 = ForwardRotor(Rotor1Forward, pos1, s2);
        int s4 = ReflectorBMap[s3];
        int s5 = BackwardRotor(Rotor1Backward, pos1, s4);
        int s6 = BackwardRotor(Rotor2Backward, pos2, s5);
        int s7 = BackwardRotor(Rotor3Backward, pos3, s6);
        return (byte)s7;
    }

    /// <summary>
    /// Evaluates forward rotor signal mapping at rotor position p.
    /// </summary>
    private static int ForwardRotor(byte[] forwardWiring, int position, int input)
    {
        int contactIn = (input + position) % AlphabetSize;
        int contactOut = forwardWiring[contactIn];
        return (contactOut - position + AlphabetSize) % AlphabetSize;
    }

    /// <summary>
    /// Evaluates reverse rotor signal mapping at rotor position p.
    /// </summary>
    private static int BackwardRotor(byte[] backwardWiring, int position, int input)
    {
        int contactIn = (input + position) % AlphabetSize;
        int contactOut = backwardWiring[contactIn];
        return (contactOut - position + AlphabetSize) % AlphabetSize;
    }

    /// <summary>
    /// Computes the index of coincidence of a byte stream with values in 0..25.
    /// </summary>
    private static double ComputeIndexOfCoincidence(byte[] stream)
    {
        int n = stream.Length;
        if (n < 2)
        {
            return 0.0;
        }

        Span<int> counts = stackalloc int[AlphabetSize];
        for (int i = 0; i < n; i++)
        {
            counts[stream[i]]++;
        }

        long numerator = 0;
        for (int k = 0; k < AlphabetSize; k++)
        {
            long c = counts[k];
            numerator += c * (c - 1);
        }

        double denominator = (double)n * (n - 1);
        return numerator / denominator;
    }

    /// <summary>
    /// Returns the higher quadgram log-likelihood between German and English for the given byte stream.
    /// </summary>
    private static double ScoreQuadgramsBestLanguage(byte[] text)
    {
        double ger = ScoreQuadgrams(text, GermanQuadLogProb);
        double eng = ScoreQuadgrams(text, EnglishQuadLogProb);
        return ger >= eng ? ger : eng;
    }

    /// <summary>
    /// Sums precomputed quadgram log probabilities over all positions i >= 3.
    /// </summary>
    private static double ScoreQuadgrams(byte[] text, double[] quadLogProb)
    {
        if (text.Length < 4)
        {
            return 0.0;
        }

        double sum = 0.0;
        int a = text[0];
        int b = text[1];
        int c = text[2];

        for (int i = 3; i < text.Length; i++)
        {
            int d = text[i];
            sum += quadLogProb[QuadIndex(a, b, c, d)];
            a = b;
            b = c;
            c = d;
        }

        return sum;
    }

    /// <summary>
    /// Computes the flattened index ((a * 26 + b) * 26 + c) * 26 + d for quadgram letters a, b, c, d in 0..25.
    /// </summary>
    private static int QuadIndex(int a, int b, int c, int d)
    {
        return (((a * AlphabetSize) + b) * AlphabetSize + c) * AlphabetSize + d;
    }

    /// <summary>
    /// Extracts uppercase A-Z letters as 0..25 bytes, ignoring case and all non-alphabetic characters.
    /// </summary>
    private static byte[] ExtractUpperLetters(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return Array.Empty<byte>();
        }

        List<byte> letters = new(input.Length);
        foreach (char ch in input)
        {
            char upper = char.ToUpperInvariant(ch);
            if (upper >= 'A' && upper <= 'Z')
            {
                letters.Add((byte)(upper - 'A'));
            }
        }

        return letters.ToArray();
    }

    /// <summary>
    /// Decodes a start position index (0..17575) into rotor 1, rotor 2, and rotor 3 positions (0..25).
    /// </summary>
    private static void DecodeStartPosition(int startPos, int unusedA, int unusedB, out int r1, out int r2, out int r3)
    {
        _ = unusedA;
        _ = unusedB;
        r1 = startPos / (AlphabetSize * AlphabetSize);
        int rem = startPos % (AlphabetSize * AlphabetSize);
        r2 = rem / AlphabetSize;
        r3 = rem % AlphabetSize;
    }

    /// <summary>
    /// Resets a 26-element plugboard map to the identity permutation (no pairs).
    /// </summary>
    private static void ResetIdentityMap(byte[] map)
    {
        for (int i = 0; i < AlphabetSize; i++)
        {
            map[i] = (byte)i;
        }
    }

    /// <summary>
    /// Counts how many disjoint plugboard pairs are currently active in the map.
    /// </summary>
    private static int CountPairsInMap(byte[] map)
    {
        int pairs = 0;
        for (int i = 0; i < AlphabetSize; i++)
        {
            if (map[i] > i)
            {
                pairs++;
            }
        }

        return pairs;
    }

    /// <summary>
    /// Collects active plugboard pairs into caller-provided buffers and returns the pair count.
    /// </summary>
    private static int CollectActivePairs(byte[] map, int[] pairA, int[] pairB)
    {
        int count = 0;
        for (int a = 0; a < AlphabetSize; a++)
        {
            int b = map[a];
            if (b > a)
            {
                pairA[count] = a;
                pairB[count] = b;
                count++;
            }
        }

        return count;
    }

    /// <summary>
    /// Compares two <see cref="CandidateScore"/> entries by descending score and ascending start position.
    /// </summary>
    private static int CompareCandidateScoreDescThenPosAsc(CandidateScore x, CandidateScore y)
    {
        int cmp = y.Score.CompareTo(x.Score);
        return cmp != 0 ? cmp : x.StartPosition.CompareTo(y.StartPosition);
    }

    /// <summary>
    /// Computes a deterministic 64-bit seed from start position and restart index.
    /// </summary>
    private static ulong ComputeDeterministicSeed(int startPos, int restart)
    {
        ulong h = 0x9E3779B97F4A7C15UL ^ ((ulong)startPos * 0xBF58476D1CE4E5B9UL) ^ ((ulong)restart * 0x94D049BB133111EBUL);
        h ^= h >> 30;
        h *= 0xBF58476D1CE4E5B9UL;
        h ^= h >> 27;
        h *= 0x94D049BB133111EBUL;
        h ^= h >> 31;
        return h == 0 ? 0x123456789ABCDEF0UL : h;
    }

    /// <summary>
    /// Throws <see cref="OperationCanceledException"/> if an <see cref="AggregateException"/> contains one or cancellation was requested.
    /// </summary>
    private static void ThrowIfOperationCanceled(AggregateException aggregate, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        foreach (Exception inner in aggregate.Flatten().InnerExceptions)
        {
            if (inner is OperationCanceledException oce)
            {
                throw oce;
            }
        }
    }

    /// <summary>
    /// Builds the 0..25 forward wiring byte table from a rotor or reflector string.
    /// </summary>
    private static byte[] BuildForwardTable(string wiring)
    {
        byte[] table = new byte[AlphabetSize];
        for (int i = 0; i < AlphabetSize; i++)
        {
            table[i] = (byte)(wiring[i] - 'A');
        }

        return table;
    }

    /// <summary>
    /// Builds the 0..25 inverse wiring byte table from a rotor wiring string.
    /// </summary>
    private static byte[] BuildBackwardTable(string wiring)
    {
        byte[] inverse = new byte[AlphabetSize];
        for (int contactIn = 0; contactIn < AlphabetSize; contactIn++)
        {
            int contactOut = wiring[contactIn] - 'A';
            inverse[contactOut] = (byte)contactIn;
        }

        return inverse;
    }

    /// <summary>
    /// Builds natural log P4 smoothed quadgram probabilities (26^4 entries) from a training corpus.
    /// </summary>
    private static double[] BuildQuadLogProbTable(string corpus)
    {
        byte[] letters = ExtractUpperLetters(corpus);
        int n = letters.Length;

        long[] count1 = new long[AlphabetSize];
        long[,] count2 = new long[AlphabetSize, AlphabetSize];
        long[,,] count3 = new long[AlphabetSize, AlphabetSize, AlphabetSize];
        long[] count4 = new long[QuadTableSize];

        AccumulateNgramCounts(letters, count1, count2, count3, count4);

        long[] prefix2 = ComputePrefix2Counts(count2);
        long[,] prefix3 = ComputePrefix3Counts(count3);
        long[] prefix4 = ComputePrefix4Counts(count4);

        double[] p1 = ComputeUnigramProbs(count1, n);
        double[,] p2 = ComputeBigramProbs(count2, prefix2, p1);
        double[,,] p3 = ComputeTrigramProbs(count3, prefix3, p2);

        return ComputeQuadgramLogProbs(count4, prefix4, p3);
    }

    /// <summary>
    /// Accumulates unigram, bigram, trigram, and quadgram counts over the corpus letters.
    /// </summary>
    private static void AccumulateNgramCounts(
        byte[] letters,
        long[] count1,
        long[,] count2,
        long[,,] count3,
        long[] count4)
    {
        int n = letters.Length;
        for (int i = 0; i < n; i++)
        {
            int a = letters[i];
            count1[a]++;

            if (i >= 1)
            {
                count2[letters[i - 1], a]++;
            }

            if (i >= 2)
            {
                count3[letters[i - 2], letters[i - 1], a]++;
            }

            if (i >= 3)
            {
                count4[QuadIndex(letters[i - 3], letters[i - 2], letters[i - 1], a)]++;
            }
        }
    }

    /// <summary>
    /// Computes prefix counts for bigrams as the sum of bigram counts for each leading letter.
    /// </summary>
    private static long[] ComputePrefix2Counts(long[,] count2)
    {
        long[] prefix = new long[AlphabetSize];
        for (int c = 0; c < AlphabetSize; c++)
        {
            long sum = 0;
            for (int d = 0; d < AlphabetSize; d++)
            {
                sum += count2[c, d];
            }

            prefix[c] = sum;
        }

        return prefix;
    }

    /// <summary>
    /// Computes prefix counts for trigrams as the sum of trigram counts for each two-letter prefix.
    /// </summary>
    private static long[,] ComputePrefix3Counts(long[,,] count3)
    {
        long[,] prefix = new long[AlphabetSize, AlphabetSize];
        for (int b = 0; b < AlphabetSize; b++)
        {
            for (int c = 0; c < AlphabetSize; c++)
            {
                long sum = 0;
                for (int d = 0; d < AlphabetSize; d++)
                {
                    sum += count3[b, c, d];
                }

                prefix[b, c] = sum;
            }
        }

        return prefix;
    }

    /// <summary>
    /// Computes prefix counts for quadgrams as the sum of quadgram counts for each three-letter prefix.
    /// </summary>
    private static long[] ComputePrefix4Counts(long[] count4)
    {
        long[] prefix = new long[AlphabetSize * AlphabetSize * AlphabetSize];
        for (int a = 0; a < AlphabetSize; a++)
        {
            for (int b = 0; b < AlphabetSize; b++)
            {
                for (int c = 0; c < AlphabetSize; c++)
                {
                    long sum = 0;
                    for (int d = 0; d < AlphabetSize; d++)
                    {
                        sum += count4[QuadIndex(a, b, c, d)];
                    }

                    prefix[((a * AlphabetSize) + b) * AlphabetSize + c] = sum;
                }
            }
        }

        return prefix;
    }

    /// <summary>
    /// Computes smoothed unigram probabilities P1(d) = (count(d) + 0.5) / (N + 13).
    /// </summary>
    private static double[] ComputeUnigramProbs(long[] count1, int totalLetters)
    {
        double[] p1 = new double[AlphabetSize];
        double denom = totalLetters + 13.0;
        for (int d = 0; d < AlphabetSize; d++)
        {
            p1[d] = (count1[d] + 0.5) / denom;
        }

        return p1;
    }

    /// <summary>
    /// Computes interpolated bigram probabilities P2(d|c) = (count(cd) + 2 * P1(d)) / (count(c) + 2).
    /// </summary>
    private static double[,] ComputeBigramProbs(long[,] count2, long[] prefix2, double[] p1)
    {
        double[,] p2 = new double[AlphabetSize, AlphabetSize];
        for (int c = 0; c < AlphabetSize; c++)
        {
            double denom = prefix2[c] + 2.0;
            for (int d = 0; d < AlphabetSize; d++)
            {
                p2[c, d] = (count2[c, d] + (2.0 * p1[d])) / denom;
            }
        }

        return p2;
    }

    /// <summary>
    /// Computes interpolated trigram probabilities P3(d|bc) = (count(bcd) + 2 * P2(d|c)) / (count(bc) + 2).
    /// </summary>
    private static double[,,] ComputeTrigramProbs(long[,,] count3, long[,] prefix3, double[,] p2)
    {
        double[,,] p3 = new double[AlphabetSize, AlphabetSize, AlphabetSize];
        for (int b = 0; b < AlphabetSize; b++)
        {
            for (int c = 0; c < AlphabetSize; c++)
            {
                double denom = prefix3[b, c] + 2.0;
                for (int d = 0; d < AlphabetSize; d++)
                {
                    p3[b, c, d] = (count3[b, c, d] + (2.0 * p2[c, d])) / denom;
                }
            }
        }

        return p3;
    }

    /// <summary>
    /// Computes natural log of interpolated quadgram probabilities ln P4(d|abc).
    /// </summary>
    private static double[] ComputeQuadgramLogProbs(long[] count4, long[] prefix4, double[,,] p3)
    {
        double[] logP4 = new double[QuadTableSize];
        for (int a = 0; a < AlphabetSize; a++)
        {
            for (int b = 0; b < AlphabetSize; b++)
            {
                for (int c = 0; c < AlphabetSize; c++)
                {
                    int pIdx = ((a * AlphabetSize) + b) * AlphabetSize + c;
                    double denom = prefix4[pIdx] + 2.0;
                    for (int d = 0; d < AlphabetSize; d++)
                    {
                        int qIdx = QuadIndex(a, b, c, d);
                        double prob4 = (count4[qIdx] + (2.0 * p3[b, c, d])) / denom;
                        logP4[qIdx] = Math.Log(prob4);
                    }
                }
            }
        }

        return logP4;
    }

    /// <summary>
    /// Stores a start position index and its ranking score.
    /// </summary>
    private readonly record struct CandidateScore(int StartPosition, double Score);

    /// <summary>
    /// Holds candidate search state, plugboard map, penalised score, and precomputed rotor table.
    /// </summary>
    private sealed class StageBResult
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="StageBResult"/> class.
        /// </summary>
        public StageBResult(
            int candidateIndex,
            int startPosition,
            double penalisedScore,
            int pairCount,
            byte[] plugboardMap,
            byte[] rotorTable)
        {
            CandidateIndex = candidateIndex;
            StartPosition = startPosition;
            PenalisedScore = penalisedScore;
            PairCount = pairCount;
            PlugboardMap = plugboardMap;
            RotorTable = rotorTable;
        }

        /// <summary>Gets the candidate index in the ranked Stage A list.</summary>
        public int CandidateIndex { get; }

        /// <summary>Gets the encoded start rotor position (0..17575).</summary>
        public int StartPosition { get; }

        /// <summary>Gets the penalised score in nats.</summary>
        public double PenalisedScore { get; }

        /// <summary>Gets the number of active plugboard pairs.</summary>
        public int PairCount { get; }

        /// <summary>Gets the 26-element plugboard involution map.</summary>
        public byte[] PlugboardMap { get; }

        /// <summary>Gets the precomputed rotor table Rtab for this start position.</summary>
        public byte[] RotorTable { get; }
    }

    /// <summary>
    /// Reusable per-worker buffers to avoid heap allocations inside search loops.
    /// </summary>
    private sealed class SearchWorkspace
    {
        /// <summary>
        /// Initializes reusable buffers for a ciphertext of the given length.
        /// </summary>
        public SearchWorkspace(int textLength)
        {
            CurrentMap = new byte[AlphabetSize];
            BestMap = new byte[AlphabetSize];
            RestartBestMap = new byte[AlphabetSize];
            PlainBuffer = new byte[textLength];
            PairA = new int[MaxPlugboardPairs];
            PairB = new int[MaxPlugboardPairs];
        }

        /// <summary>Current working plugboard map.</summary>
        public byte[] CurrentMap { get; }

        /// <summary>Best plugboard map found across the search.</summary>
        public byte[] BestMap { get; }

        /// <summary>Best plugboard map found in the current restart.</summary>
        public byte[] RestartBestMap { get; }

        /// <summary>Scratch buffer for decrypted plaintext evaluation.</summary>
        public byte[] PlainBuffer { get; }

        /// <summary>Scratch buffer for first letter of active pairs.</summary>
        public int[] PairA { get; }

        /// <summary>Scratch buffer for second letter of active pairs.</summary>
        public int[] PairB { get; }

        /// <summary>Best raw quadgram score found in Stage B.</summary>
        public double BestScore { get; set; }

        /// <summary>Pair count associated with <see cref="BestScore"/>.</summary>
        public int BestPairCount { get; set; }
    }

    /// <summary>
    /// Deterministic xorshift64* pseudo-random number generator with zero heap allocations.
    /// </summary>
    private struct DeterministicRng
    {
        private ulong _state;

        /// <summary>
        /// Initializes a deterministic RNG instance with a non-zero seed.
        /// </summary>
        public DeterministicRng(ulong seed)
        {
            _state = seed == 0 ? 0xA5A5A5A5A5A5A5A5UL : seed;
        }

        /// <summary>
        /// Returns a non-negative integer strictly less than <paramref name="maxExclusive"/>.
        /// </summary>
        public int NextInt(int maxExclusive)
        {
            ulong x = NextU64();
            return (int)(x % (ulong)maxExclusive);
        }

        /// <summary>
        /// Returns a uniformly distributed double in [0.0, 1.0).
        /// </summary>
        public double NextDouble()
        {
            ulong x = NextU64() >> 11;
            return x * (1.0 / (1UL << 53));
        }

        /// <summary>
        /// Advances the generator state and returns the next 64-bit value.
        /// </summary>
        private ulong NextU64()
        {
            ulong x = _state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            _state = x;
            return x * 0x2545F4914F6CDD1DUL;
        }
    }
}