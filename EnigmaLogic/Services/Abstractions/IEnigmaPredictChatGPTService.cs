using EnigmaLogic.Models;
using EnigmaLogic.Models.ChatGpt;

namespace EnigmaLogic.Services.Abstractions;

public interface IEnigmaPredictChatGPTService
{
    Task<EnigmaCrackResult> CrackAsync(
            string ciphertext,
            CancellationToken cancellationToken = default);
}