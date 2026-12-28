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

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using Microsoft.IdentityModel.Tokens;

internal sealed class MockProvider : HttpMessageHandler
{
    internal static readonly Uri Issuer = new("https://login.example");
    private RSA key = RSA.Create(2048);

    internal ManualClock Clock { get; } = new();

    internal string KeyId { get; private set; } = "first";

    internal string? RefreshNonce { get; set; }

    internal string Subject { get; set; } = "account-one";

    internal string? Nonce { get; set; }

    internal string? Challenge { get; set; }

    internal int Discoveries { get; private set; }

    internal int KeyRequests { get; private set; }

    internal int Exchanges { get; private set; }

    internal int Rotations { get; private set; }

    internal bool KeysOffline { get; set; }

    internal bool DenyRefresh { get; set; }

    internal bool RejectRevocation { get; set; }

    internal bool ExternalTokenEndpoint { get; set; }

    internal bool IncludeRefreshIdentity { get; set; } = true;

    internal object? Earliest { get; set; }

    internal string? Revoked { get; private set; }

    internal string? LastRefresh { get; private set; }

    internal string? Registered { get; private set; }

    internal string? Scope { get; set; } = "openid chatgpt.tokens.use.direct";

    internal int Lifetime { get; set; } = 3600;

    internal void RotateKey()
    {
        key.Dispose();
        key = RSA.Create(2048);
        KeyId = "second";
    }

    internal Task<Uri> BrowserAsync(Uri authorization, CancellationToken token)
    {
        var query = HttpUtility.ParseQueryString(authorization.Query);
        Challenge = query["code_challenge"];
        Nonce = query["nonce"];
        var id = query["client_id"] == ChatGPTOAuthClient.DynamicClientId ? "&client_id=issued-client" : string.Empty;
        return Task.FromResult(new Uri($"{query["redirect_uri"]}?state={query["state"]}&code=grant{id}"));
    }

    internal string Sign(string audience = "client", string? issuer = null, int seconds = 300, string? nonce = "nonce", string? subject = "subject")
    {
        var header = Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", kid = KeyId, typ = "JWT" }));
        var claims = new Dictionary<string, object?>
        {
            ["aud"] = audience,
            ["iss"] = issuer ?? Issuer.GetLeftPart(UriPartial.Authority),
            ["iat"] = Clock.GetUtcNow().ToUnixTimeSeconds(),
            ["exp"] = Clock.GetUtcNow().AddSeconds(seconds).ToUnixTimeSeconds(),
            ["sub"] = subject,
            ["name"] = "Taylor",
            ["picture"] = "https://img.example/avatar",
        };
        if (nonce != null)
        {
            claims["nonce"] = nonce;
        }

        var data = header + "." + Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        var signature = key.SignData(Encoding.ASCII.GetBytes(data), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return data + "." + Base64UrlEncoder.Encode(signature);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
        var form = HttpUtility.ParseQueryString(body);
        switch (request.RequestUri!.AbsolutePath)
        {
            case "/.well-known/openid-configuration":
                Discoveries++;
                return Json(new
                {
                    issuer = "https://login.example",
                    authorization_endpoint = "https://login.example/authorize",
                    token_endpoint = ExternalTokenEndpoint ? "https://other.example/token" : "https://login.example/token",
                    jwks_uri = "https://login.example/keys",
                    registration_endpoint = "https://login.example/register",
                    revocation_endpoint = "https://login.example/revoke",
                });
            case "/keys":
                KeyRequests++;
                if (KeysOffline)
                {
                    return new(HttpStatusCode.ServiceUnavailable);
                }

                var rsa = key.ExportParameters(false);
                return Json(new
                {
                    keys = new[] { new { kty = "RSA", kid = KeyId, use = "sig", alg = "RS256", n = Base64UrlEncoder.Encode(rsa.Modulus), e = Base64UrlEncoder.Encode(rsa.Exponent) } },
                });
            case "/register":
                Registered = body;
                return Json(new { client_id = "new-client" });
            case "/token":
                var refresh = form["grant_type"] == "refresh_token";
                if (refresh)
                {
                    LastRefresh = form["refresh_token"];
                    Rotations++;
                    if (DenyRefresh)
                    {
                        return Json(new { error = "invalid_grant", error_description = "private-details" }, HttpStatusCode.BadRequest);
                    }
                }
                else
                {
                    Exchanges++;
                    if (form["code"] != "grant" || !Pkce.Verify(form["code_verifier"]!, Challenge!))
                    {
                        return Json(new { error = "invalid_grant" }, HttpStatusCode.BadRequest);
                    }
                }

                var response = new Dictionary<string, object?>
                {
                    ["access_token"] = $"access-{Rotations}",
                    ["refresh_token"] = $"rotate-{Rotations}",
                    ["token_type"] = "Bearer",
                    ["expires_in"] = Lifetime,
                    ["scope"] = Scope,
                };
                if (!refresh || IncludeRefreshIdentity)
                {
                    response["id_token"] = Sign(form["client_id"]!, nonce: refresh ? RefreshNonce : Nonce, subject: Subject);
                }

                if (Earliest != null)
                {
                    response["earliest_refresh_at"] = Earliest;
                }

                return Json(response);
            case "/revoke":
                Revoked = form["token"];
                return new(RejectRevocation ? HttpStatusCode.BadRequest : HttpStatusCode.OK);
            default:
                throw new InvalidOperationException(request.RequestUri.AbsolutePath);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            key.Dispose();
        }

        base.Dispose(disposing);
    }

    private static HttpResponseMessage Json(object value, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = JsonContent.Create(value) };

    internal sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1900000000);

        public override DateTimeOffset GetUtcNow() => now;

        internal void Advance(int seconds) => now = now.AddSeconds(seconds);
    }
}
