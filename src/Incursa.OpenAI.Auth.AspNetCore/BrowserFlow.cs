// Copyright (c) Incursa
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

namespace Incursa.OpenAI.Auth.AspNetCore;

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

internal sealed class BrowserFlow(ChatGPTOAuthClient protocol, IOptions<ChatGPTAuthAspNetCoreOptions> options, IDataProtectionProvider protection, TimeProvider clock)
{
    internal const string CookieName = "__Host-ChatGPT.Transaction";
    private readonly ChatGPTAuthAspNetCoreOptions settings = options.Value;
    private readonly IDataProtector protector = protection.CreateProtector("Incursa.OpenAI.Auth.Transaction.v1", options.Value.Issuer.AbsoluteUri, options.Value.ClientId);

    internal static CookieOptions CookieOptions() => new() { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax, Path = "/", IsEssential = true };

    internal async Task<IResult> StartAsync(HttpContext context)
    {
        var urls = context.Request.Query["returnUrl"];
        var destination = urls.Count == 0 ? "/" : urls.ToString();
        if (urls.Count > 1 || !SafeDestination(destination))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidConfiguration, param: "returnUrl");
        }

        var request = await protocol.AuthorizeAsync(
            settings.ClientId,
            settings.CallbackUri!,
            hostId: settings.HostId,
            cancellationToken: context.RequestAborted).ConfigureAwait(false);
        var cookie = CookieOptions();
        cookie.MaxAge = TimeSpan.FromMinutes(10);
        var ticket = new Ticket(request.State, request.Nonce, request.Verifier, request.ExpiresAt, destination, settings.CallbackUri!);
        context.Response.Cookies.Append(CookieName, protector.Protect(JsonSerializer.Serialize(ticket)), cookie);
        return Results.Redirect(request.AuthorizationUrl.AbsoluteUri);
    }

    internal async Task<IResult> CompleteAsync(HttpContext context)
    {
        var query = context.Request.Query;
        var ticket = Read(context.Request.Cookies[CookieName]);
        if (ticket.ExpiresAt <= clock.GetUtcNow() || ticket.Callback != settings.CallbackUri ||
            query["state"].Count != 1 || ticket.State != query["state"].ToString() || !SafeDestination(ticket.ReturnUrl))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidState);
        }

        context.Response.Cookies.Delete(CookieName, CookieOptions());
        if (query.ContainsKey("error"))
        {
            throw new ChatGPTAuthError(query["error"] == "access_denied" ? ChatGPTAuthErrorCode.AccessDenied : ChatGPTAuthErrorCode.InvalidResponse);
        }

        if (query["code"].Count != 1 || query["client_id"].Count > 1)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidState);
        }

        var request = new OAuthAuthorization(settings.Issuer, settings.ClientId, ticket.Callback, ticket.State, ticket.Nonce, ticket.Verifier, ticket.ExpiresAt, false);
        var user = await protocol.SignInAsync(request, query["code"].ToString(), ticket.State, query["client_id"].FirstOrDefault(), context.RequestAborted).ConfigureAwait(false);
        var identity = new ClaimsIdentity(ChatGPTAuthExtensions.Scheme);
        identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, user.Subject));
        identity.AddClaim(new Claim("sub", user.Subject));
        if (user.Name != null)
        {
            identity.AddClaim(new Claim(ClaimTypes.Name, user.Name));
        }

        if (user.Picture != null)
        {
            identity.AddClaim(new Claim("picture", user.Picture));
        }

        await context.SignInAsync(ChatGPTAuthExtensions.Scheme, new ClaimsPrincipal(identity)).ConfigureAwait(false);
        return Results.LocalRedirect(ticket.ReturnUrl);
    }

    private static bool SafeDestination(string path)
    {
        if (path.Length is 0 or > 1024 || path[0] != '/' || path.Any(char.IsControl) || path.Contains('\\'))
        {
            return false;
        }

        var segment = path.Split('?', '#')[0];
        return !segment.StartsWith("//", StringComparison.Ordinal) &&
            !segment.Contains("%2f", StringComparison.OrdinalIgnoreCase) &&
            !segment.Contains("%5c", StringComparison.OrdinalIgnoreCase) &&
            !segment.Contains("%25", StringComparison.OrdinalIgnoreCase);
    }

    private Ticket Read(string? cookie)
    {
        try
        {
            return JsonSerializer.Deserialize<Ticket>(protector.Unprotect(cookie ?? string.Empty)) ?? throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidState);
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or FormatException)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidState);
        }
    }

    private sealed record Ticket(string State, string Nonce, string Verifier, DateTimeOffset ExpiresAt, string ReturnUrl, Uri Callback);
}
