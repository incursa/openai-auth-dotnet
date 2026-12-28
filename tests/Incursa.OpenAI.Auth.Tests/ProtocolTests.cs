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

namespace Incursa.OpenAI.Auth.Tests;

using System.Web;
using Shouldly;
using Xunit;

public sealed class ProtocolTests : IDisposable
{
    private readonly MockProvider provider = new();
    private readonly HttpClient http;
    private readonly ChatGPTOAuthClient client;

    public ProtocolTests()
    {
        http = new(provider);
        client = new(http, MockProvider.Issuer, provider.Clock);
    }

    [Fact]
    public void MatchesRfc7636Vector()
    {
        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const string expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        Pkce.Challenge(verifier).ShouldBe(expected);
        Pkce.Verify(verifier, expected).ShouldBeTrue();
        Pkce.Verify(Pkce.Generate(), expected).ShouldBeFalse();
        Should.Throw<ArgumentException>(() => Pkce.Challenge("short"));
    }

    [Fact]
    public async Task RegistersAndBuildsRequestWithSeparateRandomValues()
    {
        var callback = new Uri("http://127.0.0.1:5500/callback");
        var id = await client.RegisterAsync("App", callback, TestContext.Current.CancellationToken);
        id.ShouldBe("new-client");
        provider.Registered!.ShouldContain("redirect_uris");
        provider.Registered!.ShouldContain("none");
        var request = await client.AuthorizeAsync(id, callback, true, "host + one", cancellationToken: TestContext.Current.CancellationToken);
        var query = HttpUtility.ParseQueryString(request.AuthorizationUrl.Query);
        query["client_id"].ShouldBe(id);
        query["scope"]!.ShouldContain(ChatGPTOAuthClient.SharingScope);
        query["ext_agent_host_id"].ShouldBe("host + one");
        query["resource"].ShouldBe("https://api.openai.com/v1");
        query["code_challenge_method"].ShouldBe("S256");
        query["code_challenge"].ShouldBe(Pkce.Challenge(request.Verifier));
        query["nonce"].ShouldBe(request.Nonce);
        query["state"].ShouldNotBe(request.Nonce);
        request.AuthorizationUrl.ToString().ShouldNotContain(request.Verifier);
        provider.Discoveries.ShouldBe(1);
        var error = await Should.ThrowAsync<ChatGPTAuthError>(() => client.SignInAsync(request, "grant", "bad", cancellationToken: TestContext.Current.CancellationToken));
        error.Code.ShouldBe(ChatGPTAuthErrorCode.InvalidState);
        provider.Exchanges.ShouldBe(0);
    }

    [Fact]
    public async Task RejectsCrossOriginDiscoveryEndpoint()
    {
        provider.ExternalTokenEndpoint = true;
        var error = await Should.ThrowAsync<ChatGPTAuthError>(() => client.DiscoverAsync(TestContext.Current.CancellationToken));
        error.Code.ShouldBe(ChatGPTAuthErrorCode.InvalidResponse);
    }

    [Fact]
    public async Task CachesKeysAndDiscoveryUntilExpiry()
    {
        var token = TestContext.Current.CancellationToken;
        var user = await client.VerifyIdentityAsync(provider.Sign(), "client", "nonce", cancellationToken: token);
        user.Subject.ShouldBe("subject");
        user.Name.ShouldBe("Taylor");
        await client.VerifyIdentityAsync(provider.Sign(), "client", "nonce", cancellationToken: token);
        provider.KeyRequests.ShouldBe(1);
        provider.Clock.Advance(1000);
        await client.VerifyIdentityAsync(provider.Sign(), "client", "nonce", cancellationToken: token);
        provider.KeyRequests.ShouldBe(2);
        provider.Discoveries.ShouldBe(1);
        provider.Clock.Advance(3000);
        await client.DiscoverAsync(token);
        provider.Discoveries.ShouldBe(2);
    }

    [Fact]
    public async Task RefreshesKeySetWhenSigningKeyChanges()
    {
        var token = TestContext.Current.CancellationToken;
        await client.VerifyIdentityAsync(provider.Sign(), "client", "nonce", cancellationToken: token);
        provider.RotateKey();
        await client.VerifyIdentityAsync(provider.Sign(), "client", "nonce", cancellationToken: token);
        provider.KeyRequests.ShouldBe(2);
        provider.Discoveries.ShouldBe(1);
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("nonce")]
    [InlineData("no-nonce")]
    [InlineData("expired")]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("subject")]
    [InlineData("malformed")]
    [InlineData("binding")]
    public async Task RejectsInvalidIdentity(string scenario)
    {
        using var other = new MockProvider();
        var jwt = scenario switch
        {
            "signature" => other.Sign(),
            "nonce" => provider.Sign(nonce: "other"),
            "no-nonce" => provider.Sign(nonce: null),
            "expired" => provider.Sign(seconds: -1),
            "issuer" => provider.Sign(issuer: "https://other.example"),
            "audience" => provider.Sign("another"),
            "subject" => provider.Sign(subject: " "),
            "malformed" => "broken.jwt.value",
            _ => provider.Sign(),
        };
        var expected = scenario == "binding" ? "different" : "subject";
        var error = await Should.ThrowAsync<ChatGPTAuthError>(() => client.VerifyIdentityAsync(jwt, "client", "nonce", expected, TestContext.Current.CancellationToken));
        error.Code.ShouldBe(scenario == "binding" ? ChatGPTAuthErrorCode.AccountMismatch : ChatGPTAuthErrorCode.InvalidIdToken);
    }

    public void Dispose() => http.Dispose();
}
