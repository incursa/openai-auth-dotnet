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

namespace Incursa.OpenAI.Auth.AspNetCore.Tests;

using System.Net;
using System.Text.Json;
using System.Web;
using Incursa.OpenAI.Auth.Tests;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class EndpointTests : IAsyncLifetime
{
    private const string Callback = "https://app.example/auth/callback";
    private readonly MockProvider provider = new();
    private readonly CookieContainer cookies = new();
    private WebApplication app = null!;
    private HttpClient browser = null!;

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddSingleton<TimeProvider>(provider.Clock);
        builder.Services.AddChatGPTAuth(options =>
        {
            options.ClientId = "public-web";
            options.Issuer = MockProvider.Issuer;
            options.CallbackUri = new Uri(Callback);
        }).ConfigurePrimaryHttpMessageHandler(() => provider);
        app = builder.Build();
        app.UseAuthentication();
        app.MapChatGPTAuthEndpoints();
        app.MapGet("/principal", (HttpContext context) => context.User.FindFirst("sub")?.Value);
        await app.StartAsync(Token);
        browser = app.GetTestClient();
        browser.BaseAddress = new Uri("https://app.example");
    }

    public async ValueTask DisposeAsync()
    {
        browser.Dispose();
        await app.DisposeAsync();
        provider.Dispose();
    }

    [Fact]
    public void RegistersDependenciesAndRejectsUnsafeSettings()
    {
        app.Services.GetRequiredService<IOptions<ChatGPTAuthAspNetCoreOptions>>().Value.ClientId.ShouldBe("public-web");
        using var scope = app.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IChatGPTAuthSessionAccessor>().ShouldNotBeNull();
        var services = new ServiceCollection();
        services.AddChatGPTAuth(o => o.CallbackUri = new Uri("http://example.org/callback"));
        using var invalid = services.BuildServiceProvider();
        Should.Throw<OptionsValidationException>(() => invalid.GetRequiredService<IOptions<ChatGPTAuthAspNetCoreOptions>>().Value);
    }

    [Fact]
    public async Task SignsInProjectsClaimsAndEndsSession()
    {
        (await Body("/auth/session")).ShouldContain("\"unauthenticated\"");
        var start = await Send("/auth/sign-in?returnUrl=%2Fhome%3Ftab%3D1");
        start.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        var url = start.Headers.Location!;
        url.Host.ShouldBe("login.example");
        var query = HttpUtility.ParseQueryString(url.Query);
        query["redirect_uri"].ShouldBe(Callback);
        query["code_challenge_method"].ShouldBe("S256");
        query["code_challenge"]!.Length.ShouldBe(43);
        query["scope"]!.ShouldNotContain(ChatGPTOAuthClient.SharingScope);
        query["state"].ShouldNotBeNullOrEmpty();
        query["nonce"].ShouldNotBeNullOrEmpty();
        var cookie = start.Headers.GetValues("Set-Cookie").Single();
        cookie.ShouldContain("httponly");
        cookie.ShouldContain("secure");
        cookie.ShouldContain("samesite=lax");
        cookie.ShouldNotContain(query["nonce"]!);
        cookie.ShouldNotContain(query["state"]!);
        var callback = await provider.BrowserAsync(url, Token);
        var completed = await Send(callback.PathAndQuery);
        completed.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        completed.Headers.Location!.OriginalString.ShouldBe("/home?tab=1");
        provider.Exchanges.ShouldBe(1);
        provider.KeyRequests.ShouldBe(1);
        (await Body("/principal")).ShouldBe("account-one");
        var session = await Body("/auth/session");
        session.ShouldContain("\"authenticated\"");
        session.ShouldContain("account-one");
        session.ShouldContain("Taylor");
        session.ShouldNotContain("access-");
        session.ShouldNotContain("rotate-");
        (await Send(callback.PathAndQuery)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Send("/auth/sign-out", HttpMethod.Post)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await Body("/auth/session")).ShouldContain("\"unauthenticated\"");
    }

    [Theory]
    [InlineData("//site.example")]
    [InlineData("https://site.example")]
    [InlineData("/\\site.example")]
    [InlineData("/%2Fsite.example")]
    [InlineData("/\r\nLocation: elsewhere")]
    public async Task RejectsExternalReturnUrls(string value)
    {
        var response = await Send("/auth/sign-in?returnUrl=" + Uri.EscapeDataString(value));
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        response.Headers.Location.ShouldBeNull();
        (await response.Content.ReadAsStringAsync(Token)).ShouldContain("returnUrl");
        provider.Discoveries.ShouldBe(0);
    }

    [Theory]
    [InlineData("state", 400, "invalid_state")]
    [InlineData("cookie", 400, "invalid_state")]
    [InlineData("expired", 400, "invalid_state")]
    [InlineData("duplicate", 400, "invalid_state")]
    [InlineData("denied", 403, "access_denied")]
    [InlineData("nonce", 401, "invalid_id_token")]
    [InlineData("outage", 503, "provider_unavailable")]
    public async Task ReturnsSafeRecoveryPayload(string fault, int status, string code)
    {
        var redirect = (await Send("/auth/sign-in")).Headers.Location!;
        var callback = (await provider.BrowserAsync(redirect, Token)).PathAndQuery;
        switch (fault)
        {
            case "state":
                callback = "/auth/callback?code=grant&state=private-details";
                break;
            case "cookie":
                cookies.SetCookies(browser.BaseAddress!, "__Host-ChatGPT.Transaction=corrupt; Secure; Path=/");
                break;
            case "expired":
                provider.Clock.Advance(601);
                break;
            case "duplicate":
                callback += "&code=again";
                break;
            case "denied":
                callback = callback.Replace("code=grant", "error=access_denied&error_description=private-details", StringComparison.Ordinal);
                break;
            case "nonce":
                provider.Nonce = "private-details";
                break;
            case "outage":
                provider.KeysOffline = true;
                break;
        }

        var response = await Send(callback);
        ((int)response.StatusCode).ShouldBe(status);
        response.Headers.CacheControl!.NoStore.ShouldBeTrue();
        var body = await response.Content.ReadAsStringAsync(Token);
        body.ShouldNotContain("private-details");
        body.ShouldNotContain("access-");
        using var json = JsonDocument.Parse(body);
        var root = json.RootElement;
        root.GetProperty("error").GetProperty("code").GetString().ShouldBe(code);
        root.GetProperty("recovery").GetString().ShouldNotBeNullOrWhiteSpace();
        root.GetProperty("requiresReauthentication").GetBoolean().ShouldBe(status is 400 or 401);
        (await Body("/auth/session")).ShouldContain("\"unauthenticated\"");
    }

    [Fact]
    public async Task ReturnsLocalizedButtonAndInvalidOptionErrors()
    {
        using var model = JsonDocument.Parse(await Body("/auth/button?locale=ar-EG&text=brand"));
        model.RootElement.GetProperty("lang").GetString().ShouldBe("ar");
        model.RootElement.GetProperty("dir").GetString().ShouldBe("rtl");
        model.RootElement.GetProperty("ariaLabel").GetString().ShouldBe("تسجيل الدخول باستخدام ChatGPT");
        var response = await Send("/auth/button?locale=bad_tag");
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync(Token)).ShouldContain("invalid_presentation");
    }

    private async Task<string> Body(string path) => await (await Send(path)).Content.ReadAsStringAsync(Token);

    private async Task<HttpResponseMessage> Send(string path, HttpMethod? method = null)
    {
        var uri = new Uri(browser.BaseAddress!, path);
        using var request = new HttpRequestMessage(method ?? HttpMethod.Get, uri);
        request.Headers.TryAddWithoutValidation("Cookie", cookies.GetCookieHeader(uri));
        var response = await browser.SendAsync(request, Token);
        if (response.Headers.TryGetValues("Set-Cookie", out var headers))
        {
            foreach (var cookie in headers)
            {
                cookies.SetCookies(uri, cookie);
            }
        }

        return response;
    }
}
