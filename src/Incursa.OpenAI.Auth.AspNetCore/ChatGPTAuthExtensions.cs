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
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

/// <summary>Registers authentication and maps the browser endpoints.</summary>
public static class ChatGPTAuthExtensions
{
    /// <summary>The dedicated cookie scheme and named backchannel HTTP client.</summary>
    public const string Scheme = "ChatGPT";

    /// <summary>Registers the public-client flow. Configure the returned HTTP builder for a custom transport.</summary>
    public static IHttpClientBuilder AddChatGPTAuth(this IServiceCollection services, Action<ChatGPTAuthAspNetCoreOptions> configure)
    {
        services.AddOptions<ChatGPTAuthAspNetCoreOptions>()
            .Configure(configure)
            .Validate(o => o.IsValid(), "Supply a public client ID, HTTPS issuer and absolute HTTPS callback ending in /callback.")
            .ValidateOnStart();
        services.AddDataProtection();
        services.AddHttpContextAccessor();
        services.TryAddSingleton(TimeProvider.System);
        services.AddScoped<IChatGPTAuthSessionAccessor, SessionAccessor>();
        services.AddSingleton(provider =>
        {
            var settings = provider.GetRequiredService<IOptions<ChatGPTAuthAspNetCoreOptions>>().Value;
            var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient(Scheme);
            return new ChatGPTOAuthClient(client, settings.Issuer, provider.GetRequiredService<TimeProvider>());
        });
        services.AddSingleton<BrowserFlow>();
        services.AddAuthentication().AddCookie(Scheme, cookie =>
        {
            cookie.Cookie.Name = "__Host-ChatGPT.Session";
            cookie.Cookie.HttpOnly = true;
            cookie.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            cookie.Cookie.SameSite = SameSiteMode.Lax;
            cookie.Cookie.Path = "/";
            cookie.ExpireTimeSpan = TimeSpan.FromHours(8);
            cookie.SlidingExpiration = false;
            cookie.Events.OnRedirectToLogin = context =>
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return Task.CompletedTask;
            };
        });
        return services.AddHttpClient(Scheme)
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
    }

    /// <summary>Reads only the dedicated authentication scheme and projects display claims.</summary>
    public static async Task<ChatGPTAuthSession> GetChatGPTAuthSessionAsync(this HttpContext context)
    {
        var ticket = await context.AuthenticateAsync(Scheme).ConfigureAwait(false);
        var principal = ticket.Principal;
        if (!ticket.Succeeded || principal?.FindFirstValue(ClaimTypes.NameIdentifier) is not string subject)
        {
            return new(ChatGPTAuthStatus.Unauthenticated);
        }

        return new(ChatGPTAuthStatus.Authenticated, new(subject, principal.FindFirstValue(ClaimTypes.Name), principal.FindFirstValue("picture")));
    }

    /// <summary>Maps sign-in, callback, sign-out, session and button routes under the configured callback directory.</summary>
    public static RouteGroupBuilder MapChatGPTAuthEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var settings = endpoints.ServiceProvider.GetRequiredService<IOptions<ChatGPTAuthAspNetCoreOptions>>().Value;
        var prefix = settings.CallbackUri!.AbsolutePath[..^"/callback".Length];
        var group = endpoints.MapGroup(prefix);
        group.AllowAnonymous();
        group.AddEndpointFilter(async (context, next) =>
        {
            context.HttpContext.Response.Headers.CacheControl = "no-store";
            context.HttpContext.Response.Headers["Referrer-Policy"] = "no-referrer";
            try
            {
                return await next(context).ConfigureAwait(false);
            }
            catch (ChatGPTAuthError error)
            {
                var status = error.Code switch
                {
                    ChatGPTAuthErrorCode.ProviderUnavailable => StatusCodes.Status503ServiceUnavailable,
                    ChatGPTAuthErrorCode.AccessDenied => StatusCodes.Status403Forbidden,
                    ChatGPTAuthErrorCode.InvalidIdToken => StatusCodes.Status401Unauthorized,
                    _ => StatusCodes.Status400BadRequest,
                };
                return Results.Json(new { error, error.Recovery, error.RequiresReauthentication }, statusCode: status);
            }
        });
        group.MapGet("/sign-in", (HttpContext context, BrowserFlow flow) => flow.StartAsync(context));
        group.MapGet("/callback", (HttpContext context, BrowserFlow flow) => flow.CompleteAsync(context));
        group.MapGet("/session", (IChatGPTAuthSessionAccessor accessor) => accessor.GetSessionAsync());
        group.MapGet("/button", (string? locale, string? text) => ChatGPTSignInButtonModel.Create(new(locale, text ?? "continue")));
        group.MapPost("/sign-out", async (HttpContext context) =>
        {
            if (context.Request.Headers["Sec-Fetch-Site"] == "cross-site" ||
                (context.Request.Headers.TryGetValue("Origin", out var origin) && origin != settings.CallbackUri.GetLeftPart(UriPartial.Authority)))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            await context.SignOutAsync(Scheme).ConfigureAwait(false);
            context.Response.Cookies.Delete(BrowserFlow.CookieName, BrowserFlow.CookieOptions());
            return Results.NoContent();
        });
        return group;
    }
}
