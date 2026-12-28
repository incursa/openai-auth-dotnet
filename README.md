# Incursa.OpenAI.Auth

Sign in with ChatGPT for .NET 8 and .NET 10. Use the portable client to connect an existing application session, the local client for consented plan sharing, or the ASP.NET Core package for cookie sign-in.

| Package | Includes |
| --- | --- |
| [Incursa.OpenAI.Auth](src/Incursa.OpenAI.Auth) | Session and interaction state, localized button models in 65 languages and regions, OAuth authorization code flow, OIDC verification and encrypted multi-profile connections |
| [Incursa.OpenAI.Auth.AspNetCore](src/Incursa.OpenAI.Auth.AspNetCore) | Dependency injection, protected browser transactions, cookie authentication, claims projection and minimal API endpoints |

## Use the portable client

Reference `Incursa.OpenAI.Auth`. Implement `IChatGPTAuthAdapter` with your application's sign-in, sign-out and authoritative session reader. An adapter can also subscribe to account changes. Keep credentials inside the application boundary.

```csharp
using Incursa.OpenAI.Auth;

static async Task<ChatGPTAuthSession> ConnectAsync(
    IChatGPTAuthAdapter adapter, CancellationToken cancellationToken)
{
    using var client = new ChatGPTAuthClient(adapter);
    using var subscription = client.Subscribe(snapshot =>
    {
        var button = ChatGPTSignInButtonModel.Create(
            new(Locale: "fr-CA", Text: "sign-in"), busy: snapshot.Busy);
        Console.WriteLine($"{button.Label} ({snapshot.State})");
    });

    await client.SignInAsync(cancellationToken);
    return client.Session.Snapshot;
}
```

Keep a client for the lifetime of a view when handling redirects. A completed interaction and an authenticated session are separate states. After a redirect, reconcile the application session and call `Recover(expectedState)` with the snapshot you checked. Use `abandonPending: true` only after checking the external transaction. It retires local work without cancelling the provider's transaction. Observers run synchronously, so keep callbacks short.

For a brand-only button, render `Label` with the localized `AriaLabel`, `Lang` and `Dir`. The host supplies any approved mark. No images or font binaries are bundled.

## Connect a local account

The local flow requests `chatgpt.tokens.use.direct` and offline access. Supply an application-owned browser callback delegate. Bind the loopback listener before opening the system browser, validate the callback host and path, return the complete URI and stop listening after the attempt. Use cancellation to bound the wait.

```csharp
using Incursa.OpenAI.Auth;

static async Task<ConnectionSnapshot> ConnectLocalAsync(
    byte[] key, string file, Uri callback,
    Func<Uri, CancellationToken, Task<Uri>> openBrowser,
    CancellationToken cancellationToken)
{
    using var http = new HttpClient(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
    });
    using var protector = new AesCredentialProtector(key);
    var store = new FileConnectionStore(file, protector);
    var client = new ChatGPTLocalClient(http, store, new("Example app"));
    await client.SignInAsync("personal", callback, openBrowser, cancellationToken);
    return await client.GetSnapshotAsync(cancellationToken);
}
```

Use a stable random 32-byte key from secure storage outside the connection directory or implement `ICredentialProtector` with your platform vault. Use a private application directory. For temporary connections, reuse an `InMemoryConnectionStore` instance. Keep stores separate per application and issuer.

- Omit `ClientId` for the ChatGPT first-login registration flow, or supply a registered public identifier. `ChatGPTOAuthClient.RegisterAsync` also supports providers advertising a native registration endpoint.
- `SwitchProfileAsync` selects the profile for subsequent calls. `GetAccessTokenAsync` returns a sensitive bearer token for trusted code. Never log it or send it to browser code. `RefreshAsync` requests immediate rotation subject to the provider's earliest refresh time.
- Rotation checkpoints the successor before verifying any new ID token. After a key-service outage, retry token acquisition using the same store. Verification uses the original receipt time. An account mismatch disconnects the affected profile during refresh.
- `SignOutAsync` clears local credentials and retains the profile binding. A false result means remote revocation was unconfirmed. Inspect `ChatGPTAuthError.Code`, `Retryable`, `RequiresReauthentication` and `Recovery` to guide recovery.
- Reuse the HTTP client in long-lived applications. Supply an optional `TimeProvider` for deterministic testing. Discovery and signing keys are cached per protocol client.

## Host ASP.NET Core sign-in

Reference `Incursa.OpenAI.Auth.AspNetCore` in an ASP.NET Core application. Register the exact HTTPS callback URL for a public client and configure `ChatGPT:ClientId` and `ChatGPT:CallbackUri` in the host. The callback path sets the route prefix. This example assumes `https://app.example/auth/chatgpt/callback`.

```csharp
using Incursa.OpenAI.Auth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddChatGPTAuth(options =>
{
    options.ClientId = builder.Configuration["ChatGPT:ClientId"]!;
    options.CallbackUri = new Uri(builder.Configuration["ChatGPT:CallbackUri"]!);
});
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();
app.MapChatGPTAuthEndpoints();
app.MapGet("/me", (IChatGPTAuthSessionAccessor accessor) => accessor.GetSessionAsync())
    .RequireAuthorization();
app.Run();
```

| Method | Path | Behavior |
| --- | --- | --- |
| GET | `/auth/chatgpt/sign-in?returnUrl=/me` | Starts sign-in and sets a protected ten-minute transaction cookie. Only local return paths are accepted. |
| GET | `/auth/chatgpt/callback` | Checks state, exchanges the code with PKCE, verifies the ID token and issues an eight-hour session cookie. |
| GET | `/auth/chatgpt/session` | Returns session status and optional display claims. |
| GET | `/auth/chatgpt/button?locale=ar&text=brand` | Returns a localized presentation model. Text options are `continue`, `sign-in` and `brand`. |
| POST | `/auth/chatgpt/sign-out` | Clears the browser session and transaction cookies. |

The web flow requests identity scopes only. It discards provider tokens after verification. Use `IChatGPTAuthSessionAccessor` in scoped services. If the app has other authentication schemes, select `ChatGPTAuthExtensions.Scheme` in the relevant policy. Persist and protect the ASP.NET Core Data Protection key ring across instances, serve only over HTTPS and exclude callback queries and cookies from logs.

## Local development

Use the .NET 10 SDK selected by `global.json`. Both libraries target `net8.0;net10.0`. Tests run on .NET 10 with synthetic credentials, locally signed JWTs and TestServer.

```bash
export PATH="/home/box/.dotnet:$PATH"
dotnet restore Incursa.OpenAI.Auth.slnx
dotnet build Incursa.OpenAI.Auth.slnx -c Release
dotnet test Incursa.OpenAI.Auth.slnx -c Release
dotnet pack Incursa.OpenAI.Auth.slnx -c Release -o artifacts
```

## License and provenance

[Apache-2.0](LICENSE). The portable layer translates [openai/auth-javascript](https://github.com/openai/auth-javascript). The separately licensed Sign in with ChatGPT devkit grants no commercial-use rights without a separate written agreement with OpenAI. See [NOTICE.md](NOTICE.md) and the [upstream baseline](docs/upstream-baseline.md) for exact revisions, licensing boundaries and release checks.
