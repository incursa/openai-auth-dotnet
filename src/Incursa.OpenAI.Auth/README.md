# Incursa.OpenAI.Auth

Add Sign in with ChatGPT to a .NET 8 or .NET 10 application. Use an adapter to connect the sign-in flow to your existing session, or use the local client for consented plan sharing.

```sh
dotnet add package Incursa.OpenAI.Auth
```

Implement `IChatGPTAuthAdapter` with your application's sign-in, sign-out and session reader. Keep the client alive while the user interacts with the view.

```csharp
using Incursa.OpenAI.Auth;

using var client = new ChatGPTAuthClient(adapter);
await client.SignInAsync(cancellationToken);
var session = client.Session.Snapshot;
```

After a redirect, reconcile the application session before calling `Recover`. For local accounts, see the [browser callback and storage example](https://github.com/incursa/openai-auth-dotnet/blob/main/README.md#connect-a-local-account).

For cookie authentication and browser endpoints, use [Incursa.OpenAI.Auth.AspNetCore](https://github.com/incursa/openai-auth-dotnet/blob/main/src/Incursa.OpenAI.Auth.AspNetCore/README.md). See the [notices](https://github.com/incursa/openai-auth-dotnet/blob/main/NOTICE.md) for attribution and licensing.
