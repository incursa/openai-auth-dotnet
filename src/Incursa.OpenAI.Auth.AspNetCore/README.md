# Incursa.OpenAI.Auth.AspNetCore

Add Sign in with ChatGPT to an ASP.NET Core application on .NET 8 or .NET 10. The package provides cookie authentication, protected browser transactions and minimal API endpoints.

```sh
dotnet add package Incursa.OpenAI.Auth.AspNetCore
```

Register a public client and an exact HTTPS callback URL ending in `/callback`. Set `ChatGPT:ClientId` and `ChatGPT:CallbackUri` in your application configuration.

```csharp
using Incursa.OpenAI.Auth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddChatGPTAuth(options =>
{
    options.ClientId = builder.Configuration["ChatGPT:ClientId"]!;
    options.CallbackUri = new Uri(builder.Configuration["ChatGPT:CallbackUri"]!);
});

var app = builder.Build();
app.UseHttpsRedirection();
app.UseAuthentication();
app.MapChatGPTAuthEndpoints();
app.Run();
```

With a callback at `/auth/chatgpt/callback`, direct users to `/auth/chatgpt/sign-in` to start sign-in. Read the session through `IChatGPTAuthSessionAccessor`.

See the [endpoint guide](https://github.com/incursa/openai-auth-dotnet/blob/main/README.md#host-aspnet-core-sign-in) and [notices](https://github.com/incursa/openai-auth-dotnet/blob/main/NOTICE.md).
