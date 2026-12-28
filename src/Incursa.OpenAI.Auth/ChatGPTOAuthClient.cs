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

namespace Incursa.OpenAI.Auth;

using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

/// <summary>Public-client OAuth and OIDC operations. Reuse this instance to cache discovery and signing keys.</summary>
public sealed class ChatGPTOAuthClient
{
    /// <summary>Bootstrap identifier used when registering through the ChatGPT callback.</summary>
    public const string DynamicClientId = "dynamic_agent_client";

    /// <summary>Permission to share plan access with a local application.</summary>
    public const string SharingScope = "chatgpt.tokens.use.direct";

    private const string Resource = "https://api.openai.com/v1";
    private readonly SemaphoreSlim cacheLock = new(1);
    private readonly HttpClient http;
    private readonly Uri issuer;
    private readonly TimeProvider clock;
    private OAuthMetadata? metadata;
    private DateTimeOffset metadataExpiry;
    private JsonWebKeySet? keys;
    private DateTimeOffset keysExpiry;

    /// <summary>Initializes a new instance of the <see cref="ChatGPTOAuthClient"/> class. Disable redirects on the supplied transport.</summary>
    public ChatGPTOAuthClient(HttpClient httpClient, Uri? issuer = null, TimeProvider? timeProvider = null)
    {
        http = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        clock = timeProvider ?? TimeProvider.System;
        this.issuer = issuer ?? new Uri("https://auth.openai.com");
        if (!IsIssuer(this.issuer))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidConfiguration, param: "issuer");
        }
    }

    /// <summary>Checks the trusted issuer base URL.</summary>
    public static bool IsIssuer(Uri value) => value is { IsAbsoluteUri: true, Scheme: "https", UserInfo: "", Query: "", Fragment: "" };

    /// <summary>Retrieves validated OpenID metadata, cached for one hour.</summary>
    public async Task<OAuthMetadata> DiscoverAsync(CancellationToken cancellationToken = default)
    {
        await cacheLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (metadata != null && metadataExpiry > clock.GetUtcNow())
            {
                return metadata;
            }

            var address = issuer.AbsoluteUri.TrimEnd('/');
            var data = await SendAsync(new Uri(address + "/.well-known/openid-configuration"), null, cancellationToken).ConfigureAwait(false);
            var name = Required(data, "issuer");
            if (name != address && name != issuer.OriginalString)
            {
                throw InvalidResponse();
            }

            Uri Endpoint(string field)
            {
                if (!Uri.TryCreate(Required(data, field), UriKind.Absolute, out var uri) ||
                    uri.GetLeftPart(UriPartial.Authority) != issuer.GetLeftPart(UriPartial.Authority) ||
                    uri.UserInfo.Length != 0 || uri.Fragment.Length != 0)
                {
                    throw InvalidResponse();
                }

                return uri;
            }

            var result = new OAuthMetadata(
                name,
                Endpoint("authorization_endpoint"),
                Endpoint("token_endpoint"),
                Endpoint("jwks_uri"),
                data.TryGetProperty("registration_endpoint", out _) ? Endpoint("registration_endpoint") : null,
                data.TryGetProperty("revocation_endpoint", out _) ? Endpoint("revocation_endpoint") : null);
            if (metadata?.JwksUri != result.JwksUri)
            {
                keys = null;
            }

            metadata = result;
            metadataExpiry = clock.GetUtcNow().AddHours(1);
            return result;
        }
        finally
        {
            cacheLock.Release();
        }
    }

    /// <summary>Registers a native public client at a discovered registration endpoint.</summary>
    public async Task<string> RegisterAsync(string name, Uri redirectUri, CancellationToken cancellationToken = default)
    {
        ValidateRedirect(redirectUri);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var provider = await DiscoverAsync(cancellationToken).ConfigureAwait(false);
        var endpoint = provider.RegistrationEndpoint ?? throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidConfiguration);
        var body = JsonContent.Create(new
        {
            client_name = name,
            redirect_uris = new[] { redirectUri.AbsoluteUri },
            grant_types = new[] { "authorization_code", "refresh_token" },
            response_types = new[] { "code" },
            token_endpoint_auth_method = "none",
            application_type = "native",
        });
        return Required(await SendAsync(endpoint, body, cancellationToken).ConfigureAwait(false), "client_id");
    }

    /// <summary>Builds an authorization code request. Sharing requires explicit opt-in.</summary>
    public async Task<OAuthAuthorization> AuthorizeAsync(
        string clientId,
        Uri redirectUri,
        bool shareTokens = false,
        string? hostId = null,
        string? applicationName = null,
        CancellationToken cancellationToken = default)
    {
        ValidateRedirect(redirectUri);
        if (string.IsNullOrWhiteSpace(clientId) || (clientId == DynamicClientId && string.IsNullOrWhiteSpace(applicationName)))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidConfiguration);
        }

        var provider = await DiscoverAsync(cancellationToken).ConfigureAwait(false);
        var state = Pkce.Generate();
        var nonce = Pkce.Generate();
        var verifier = Pkce.Generate();
        var fields = new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri.AbsoluteUri,
            ["scope"] = shareTokens ? $"openid profile email offline_access resource.invoke {SharingScope}" : "openid profile email",
            ["state"] = state,
            ["nonce"] = nonce,
            ["code_challenge"] = Pkce.Challenge(verifier),
            ["code_challenge_method"] = "S256",
        };
        if (shareTokens)
        {
            fields["resource"] = Resource;
        }

        if (!string.IsNullOrWhiteSpace(hostId))
        {
            fields["ext_agent_host_id"] = hostId;
        }

        if (clientId == DynamicClientId)
        {
            fields["agent_name_hint"] = applicationName!;
        }

        using var query = new FormUrlEncodedContent(fields);
        var endpoint = provider.AuthorizationEndpoint;
        var url = endpoint.AbsoluteUri + (endpoint.Query.Length > 0 ? "&" : "?") + await query.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        return new(new Uri(url), clientId, redirectUri, state, nonce, verifier, clock.GetUtcNow().AddMinutes(10), shareTokens);
    }

    /// <summary>Exchanges a code and returns only verified display claims to the web application.</summary>
    public async Task<ChatGPTAuthUser> SignInAsync(OAuthAuthorization request, string code, string state, string? returnedClientId = null, CancellationToken cancellationToken = default)
    {
        var result = await ExchangeAsync(request, code, state, returnedClientId, cancellationToken).ConfigureAwait(false);
        return result.User;
    }

    /// <summary>Validates an RS256 identity against the issuer, client, authorization nonce and optional saved subject.</summary>
    public Task<ChatGPTAuthUser> VerifyIdentityAsync(string idToken, string clientId, string nonce, string? subject = null, CancellationToken cancellationToken = default) =>
        VerifyAsync(idToken, clientId, nonce, subject, clock.GetUtcNow(), false, cancellationToken);

    /// <summary>Revokes a refresh token at the advertised provider endpoint.</summary>
    public async Task RevokeAsync(string clientId, string refreshToken, CancellationToken cancellationToken = default)
    {
        var provider = await DiscoverAsync(cancellationToken).ConfigureAwait(false);
        var endpoint = provider.RevocationEndpoint ?? throw new ChatGPTAuthError(ChatGPTAuthErrorCode.RevocationFailed);
        var fields = new Dictionary<string, string>
        {
            ["client_id"] = clientId,
            ["token"] = refreshToken,
            ["token_type_hint"] = "refresh_token",
        };
        await SendAsync(endpoint, new FormUrlEncodedContent(fields), cancellationToken, true).ConfigureAwait(false);
    }

    internal async Task<(string ClientId, OAuthTokens Tokens, ChatGPTAuthUser User)> ExchangeAsync(
        OAuthAuthorization request, string code, string state, string? returnedClientId, CancellationToken token)
    {
        var id = returnedClientId ?? request.ClientId;
        if (clock.GetUtcNow() >= request.ExpiresAt || !Pkce.Matches(request.State, state) || string.IsNullOrWhiteSpace(code) ||
            id == DynamicClientId || (request.ClientId != DynamicClientId && id != request.ClientId) ||
            (request.ClientId == DynamicClientId && (id.Length is 0 or > 200 || id.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')))))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidState);
        }

        var fields = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = id,
            ["code"] = code,
            ["redirect_uri"] = request.RedirectUri.AbsoluteUri,
            ["code_verifier"] = request.Verifier,
        };
        var tokens = await TokenAsync(fields, request.ShareTokens, token).ConfigureAwait(false);
        var identity = await VerifyIdentityAsync(tokens.IdToken ?? throw InvalidResponse(), id, request.Nonce, cancellationToken: token).ConfigureAwait(false);
        return (id, tokens, identity);
    }

    internal Task<OAuthTokens> RotateAsync(string clientId, string refreshToken, CancellationToken token) =>
        TokenAsync(
            new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["client_id"] = clientId,
                ["refresh_token"] = refreshToken,
            },
            true,
            token);

    internal async Task<ChatGPTAuthUser> VerifyAsync(
        string idToken, string clientId, string nonce, string? subject, DateTimeOffset receivedAt, bool refresh, CancellationToken token)
    {
        var provider = await DiscoverAsync(token).ConfigureAwait(false);
        var handler = new JsonWebTokenHandler { MapInboundClaims = false };
        var invalid = new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidIdToken);
        if (string.IsNullOrWhiteSpace(idToken) || !handler.CanReadToken(idToken) || string.IsNullOrWhiteSpace(nonce) || string.IsNullOrWhiteSpace(clientId))
        {
            throw invalid;
        }

        var signingKeys = await GetKeysAsync(provider.JwksUri, null, token).ConfigureAwait(false);
        var parameters = new TokenValidationParameters
        {
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidIssuer = provider.Issuer,
            ValidAudience = clientId,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,
            IssuerSigningKeys = signingKeys.Keys,
            LifetimeValidator = (start, end, _, _) => end > receivedAt.UtcDateTime && (start == null || start <= receivedAt.UtcDateTime),
        };
        var result = await handler.ValidateTokenAsync(idToken, parameters).ConfigureAwait(false);
        if (result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            parameters.IssuerSigningKeys = (await GetKeysAsync(provider.JwksUri, signingKeys, token).ConfigureAwait(false)).Keys;
            result = await handler.ValidateTokenAsync(idToken, parameters).ConfigureAwait(false);
        }

        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt || jwt.IsEncrypted)
        {
            throw invalid;
        }

        using var payload = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
        var claims = payload.RootElement;
        string? Claim(string key) => Optional(claims, key);
        var sub = Claim("sub");
        var azp = Claim("azp");
        if (string.IsNullOrWhiteSpace(sub) || Claim("iss") != provider.Issuer ||
            (claims.TryGetProperty("iat", out var issued) &&
                (issued.ValueKind != JsonValueKind.Number || !issued.TryGetInt64(out var seconds) || seconds > receivedAt.ToUnixTimeSeconds() + 60)) ||
            ((jwt.Audiences.Count() > 1 || claims.TryGetProperty("azp", out _)) && azp != clientId) ||
            ((!refresh || claims.TryGetProperty("nonce", out _)) && !Pkce.Matches(nonce, Claim("nonce"))))
        {
            throw invalid;
        }

        if (subject != null && sub != subject)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.AccountMismatch);
        }

        return new(sub, Claim("name"), Claim("picture"));
    }

    private static void ValidateRedirect(Uri uri)
    {
        if (!uri.IsAbsoluteUri || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 ||
            (uri.Scheme != "https" && !(uri.Scheme == "http" && uri.IsLoopback)))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidConfiguration, param: "redirectUri");
        }
    }

    private static ChatGPTAuthError InvalidResponse() => new(ChatGPTAuthErrorCode.InvalidResponse);

    private static string? Optional(JsonElement json, string name) =>
        json.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(value.GetString())
            ? value.GetString()
            : null;

    private static string Required(JsonElement json, string name) => Optional(json, name) ?? throw InvalidResponse();

    private async Task<JsonWebKeySet> GetKeysAsync(Uri endpoint, JsonWebKeySet? previous, CancellationToken token)
    {
        await cacheLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            if (keys != null && keysExpiry > clock.GetUtcNow() && keys != previous)
            {
                return keys;
            }

            var data = await SendAsync(endpoint, null, token).ConfigureAwait(false);
            try
            {
                var set = new JsonWebKeySet(data.GetRawText());
                foreach (var key in set.Keys.ToArray())
                {
                    if ((key.KeyOps.Count > 0 && !key.KeyOps.Contains("verify")) || key.Kty != "RSA" || key.Use is not (null or "sig") || key.Alg is not (null or "RS256"))
                    {
                        set.Keys.Remove(key);
                    }
                }

                if (set.Keys.Count == 0)
                {
                    throw InvalidResponse();
                }

                keys = set;
                keysExpiry = clock.GetUtcNow().AddMinutes(15);
                return set;
            }
            catch (ArgumentException)
            {
                throw InvalidResponse();
            }
        }
        finally
        {
            cacheLock.Release();
        }
    }

    private async Task<OAuthTokens> TokenAsync(Dictionary<string, string> fields, bool share, CancellationToken token)
    {
        var provider = await DiscoverAsync(token).ConfigureAwait(false);
        if (share)
        {
            fields["resource"] = Resource;
        }

        var data = await SendAsync(provider.TokenEndpoint, new FormUrlEncodedContent(fields), token).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        string? Field(string name) => data.TryGetProperty(name, out _) ? Required(data, name) : null;
        if (!data.TryGetProperty("expires_in", out var expiry) || expiry.ValueKind != JsonValueKind.Number ||
            !expiry.TryGetInt32(out var seconds) || seconds <= 0 ||
            (Field("token_type") is string type && !type.Equals("Bearer", StringComparison.OrdinalIgnoreCase)))
        {
            throw InvalidResponse();
        }

        DateTimeOffset? earliest = null;
        if (data.TryGetProperty("earliest_refresh_at", out var time))
        {
            earliest = time.ValueKind switch
            {
                JsonValueKind.Number when time.TryGetInt64(out var unix) && unix is >= 0 and <= 253402300799 => DateTimeOffset.FromUnixTimeSeconds(unix),
                JsonValueKind.String when DateTimeOffset.TryParse(time.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date) => date,
                _ => throw InvalidResponse(),
            };
        }

        return new(Required(data, "access_token"), Field("refresh_token"), Field("id_token"), now, now.AddSeconds(seconds), earliest, Field("scope"));
    }

    private async Task<JsonElement> SendAsync(Uri uri, HttpContent? content, CancellationToken token, bool empty = false)
    {
        using var request = new HttpRequestMessage(content == null ? HttpMethod.Get : HttpMethod.Post, uri) { Content = content };
        try
        {
            using var response = await http.SendAsync(request, token).ConfigureAwait(false);
            var status = (int)response.StatusCode;
            if (status >= 500 || status is 408 or 429)
            {
                throw new ChatGPTAuthError(ChatGPTAuthErrorCode.ProviderUnavailable, status: status);
            }

            if (empty)
            {
                return response.IsSuccessStatusCode ? default : throw new ChatGPTAuthError(ChatGPTAuthErrorCode.RevocationFailed);
            }

            // Finish parsing a received response even if the caller cancels after rotation.
            var json = await response.Content.ReadFromJsonAsync<JsonElement>(CancellationToken.None).ConfigureAwait(false);
            if (json.ValueKind != JsonValueKind.Object)
            {
                throw InvalidResponse();
            }

            if (!response.IsSuccessStatusCode)
            {
                var code = Optional(json, "error") switch
                {
                    "invalid_grant" => ChatGPTAuthErrorCode.ReauthRequired,
                    "refresh_not_ready" => ChatGPTAuthErrorCode.RefreshNotReady,
                    "temporarily_unavailable" => ChatGPTAuthErrorCode.ProviderUnavailable,
                    "access_denied" => ChatGPTAuthErrorCode.AccessDenied,
                    _ => ChatGPTAuthErrorCode.InvalidResponse,
                };
                throw new ChatGPTAuthError(code, status: status);
            }

            return json;
        }
        catch (JsonException)
        {
            throw InvalidResponse();
        }
        catch (Exception ex) when (ex is HttpRequestException || (ex is OperationCanceledException && !token.IsCancellationRequested))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.ProviderUnavailable);
        }
    }
}
