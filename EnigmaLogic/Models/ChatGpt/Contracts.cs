using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using EnigmaLogic.Models;
using EnigmaLogic.Services.Abstractions;

namespace EnigmaLogic.Models.ChatGpt;

/// <summary>
/// Result of a ciphertext-only Enigma cryptanalysis operation.
/// </summary>
public sealed record EnigmaCrackResult(
        bool Success,
        string Plaintext,
        EnigmaSettings Settings,
        double Fitness,
        double IndexOfCoincidence,
        int Iterations,
        bool Converged
    );