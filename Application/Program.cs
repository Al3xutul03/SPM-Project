using EnigmaLogic.Services;
using EnigmaLogic.Services.Abstractions;
using EnigmaLogic.Services.Cryptography;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddSingleton<IEnigmaSimService, EnigmaSimService>();
builder.Services.AddSingleton<IEnigmaServiceDeepSeek, EnigmaServiceDeepSeek>();
builder.Services.AddSingleton<IEnigmaSimServiceDeepSeek, EnigmaSimServiceDeepSeek>();
builder.Services.AddSingleton<IEnigmaPredictServiceDeepSeek, EnigmaPredictServiceDeepSeek>();
builder.Services.AddSingleton<IEnigmaPredictClaudeService, EnigmaPredictClaudeService>();
builder.Services.AddSingleton<IEnigmaPredictChatGPTService, EnigmaPredictChatGPTService>();
builder.Services.AddScoped<IEnigmaPredictGrokService, EnigmaPredictGrokService>();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();

app.UseAuthorization();

app.MapStaticAssets();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();