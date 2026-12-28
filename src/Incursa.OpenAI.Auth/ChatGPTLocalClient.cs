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

using System.Security.Cryptography;
using System.Text.Json;
using System.Web;

/// <summary>Manages local plan-sharing connections. The application owns the browser and callback listener.</summary>
public sealed class ChatGPTLocalClient
{
    private readonly ChatGPTOAuthClient protocol;
    private readonly IConnectionStore store;
    private readonly ChatGPTLocalOptions options;
    private readonly TimeProvider clock;
    private readonly string issuer;

    /// <summary>Initializes a new instance of the <see cref="ChatGPTLocalClient"/> class.</summary>
    public ChatGPTLocalClient(HttpClient httpClient, IConnectionStore store, ChatGPTLocalOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(options.ApplicationName);
        this.store = store ?? throw new ArgumentNullException(nameof(store));
        this.options = options;
        clock = timeProvider ?? TimeProvider.System;
        var authority = options.Issuer ?? new Uri("https://auth.openai.com");
        protocol = new(httpClient, authority, clock);
        issuer = authority.AbsoluteUri;
    }

    /// <summary>Gets profile metadata without returning OAuth credentials or registrations.</summary>
    public async Task<ConnectionSnapshot> GetSnapshotAsync(CancellationToken cancellationToken = default)
    {
        using var lease = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        var state = Load(lease);
        return new(state.Active, state.Profiles.Select(pair => Project(pair.Key, pair.Value)).ToArray());
    }

    /// <summary>Opens an authorization URL via the supplied delegate and validates the complete callback URI.</summary>
    public async Task<ConnectionProfile> SignInAsync(
        string profile,
        Uri redirectUri,
        Func<Uri, CancellationToken, Task<Uri>> authorize,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(profile);
        if (!redirectUri.IsAbsoluteUri || redirectUri.Query.Length > 0)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidConfiguration, param: "redirectUri");
        }

        Profile? previous;
        using (var read = await store.OpenAsync(cancellationToken).ConfigureAwait(false))
        {
            previous = Load(read).Profiles.GetValueOrDefault(profile);
        }

        var clientId = previous?.ClientId ?? options.ClientId ?? ChatGPTOAuthClient.DynamicClientId;
        var request = await protocol.AuthorizeAsync(clientId, redirectUri, true, options.HostId, options.ApplicationName, cancellationToken).ConfigureAwait(false);
        var callback = await authorize(request.AuthorizationUrl, cancellationToken).ConfigureAwait(false);
        if (!callback.IsAbsoluteUri || callback.GetLeftPart(UriPartial.Path) != redirectUri.GetLeftPart(UriPartial.Path) || callback.Fragment.Length != 0)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidState);
        }

        var query = HttpUtility.ParseQueryString(callback.Query);
        if (!Pkce.Matches(request.State, query["state"]) || query.GetValues("code")?.Length > 1 || query.GetValues("client_id")?.Length > 1)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidState);
        }

        if (query["error"] != null)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.AccessDenied);
        }

        using var lease = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        var state = Load(lease);
        if (state.Profiles.GetValueOrDefault(profile) != previous)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.StaleRecovery);
        }

        var result = await protocol.ExchangeAsync(request, query["code"] ?? string.Empty, request.State, query["client_id"], cancellationToken).ConfigureAwait(false);
        if (previous != null && previous.User.Subject != result.User.Subject)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.AccountMismatch);
        }

        EnsureSharing(result.Tokens);
        var saved = new Profile(result.ClientId, result.User, request.Nonce, result.Tokens, false);
        state.Profiles[profile] = saved;
        Save(lease, state with { Active = profile });
        return Project(profile, saved);
    }

    /// <summary>Selects an existing profile for subsequent operations.</summary>
    public async Task SwitchProfileAsync(string profile, CancellationToken cancellationToken = default)
    {
        using var lease = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        var state = Load(lease);
        if (!state.Profiles.ContainsKey(profile))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidConfiguration, param: "profile");
        }

        Save(lease, state with { Active = profile });
    }

    /// <summary>Returns a sensitive bearer token, refreshing near expiry and resuming pending verification first.</summary>
    public Task<string> GetAccessTokenAsync(CancellationToken cancellationToken = default) => AcquireAsync(false, cancellationToken);

    /// <summary>Requests rotation now, subject to the provider's earliest refresh time.</summary>
    public async Task RefreshAsync(CancellationToken cancellationToken = default) =>
        await AcquireAsync(true, cancellationToken).ConfigureAwait(false);

    /// <summary>Removes local credentials first. Returns false if remote revocation cannot be confirmed.</summary>
    public async Task<bool> SignOutAsync(CancellationToken cancellationToken = default)
    {
        using var lease = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        var state = Load(lease);
        if (state.Active == null || state.Profiles[state.Active].Tokens == null)
        {
            return true;
        }

        var profile = state.Profiles[state.Active];
        Disconnect(lease, state, profile);
        if (profile.Tokens?.RefreshToken is not string refresh)
        {
            return false;
        }

        try
        {
            await protocol.RevokeAsync(profile.ClientId, refresh, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (ChatGPTAuthError)
        {
            return false;
        }
    }

    private static void EnsureSharing(OAuthTokens tokens)
    {
        if (tokens.Scope != null && !tokens.Scope.Split(' ').Contains(ChatGPTOAuthClient.SharingScope))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.ReauthRequired);
        }
    }

    private static ConnectionProfile Project(string id, Profile profile) =>
        new(id, profile.User, profile.Tokens != null && !profile.Pending, profile.Pending, profile.Tokens?.ExpiresAt);

    private static void Save(IConnectionLease lease, Document state)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(state);
        try
        {
            lease.Commit(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void Disconnect(IConnectionLease lease, Document state, Profile profile)
    {
        state.Profiles[state.Active!] = profile with { Tokens = null, Pending = false, Nonce = string.Empty };
        Save(lease, state);
    }

    private Document Load(IConnectionLease lease)
    {
        if (lease.Read() is not byte[] bytes)
        {
            return new(issuer, null, []);
        }

        try
        {
            var state = JsonSerializer.Deserialize<Document>(bytes);
            if (state == null || state.Issuer != issuer || state.Profiles == null ||
                (state.Active != null && !state.Profiles.ContainsKey(state.Active)) ||
                state.Profiles.Values.Any(p => p?.User == null || string.IsNullOrWhiteSpace(p.ClientId) ||
                    (options.ClientId != null && p.ClientId != options.ClientId) ||
                    (p.Pending && p.Tokens?.IdToken == null) ||
                    (p.Tokens != null && (string.IsNullOrWhiteSpace(p.Nonce) || string.IsNullOrWhiteSpace(p.Tokens.AccessToken)))))
            {
                throw new ChatGPTAuthError(ChatGPTAuthErrorCode.StorageInvalid);
            }

            return state;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.StorageInvalid);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private async Task<string> AcquireAsync(bool force, CancellationToken token)
    {
        using var lease = await store.OpenAsync(token).ConfigureAwait(false);
        var state = Load(lease);
        if (state.Active == null || state.Profiles[state.Active].Tokens is not OAuthTokens tokens)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.ReauthRequired);
        }

        var profile = state.Profiles[state.Active];
        try
        {
            EnsureSharing(tokens);
            if (profile.Pending)
            {
                profile = await FinalizeAsync(lease, state, profile, token).ConfigureAwait(false);
                force = false;
            }

            var now = clock.GetUtcNow();
            if (!force && tokens.ExpiresAt > now &&
                (tokens.ExpiresAt > now.AddMinutes(1) || tokens.EarliestRefreshAt > now || tokens.RefreshToken == null))
            {
                return tokens.AccessToken;
            }

            if (tokens.EarliestRefreshAt > now)
            {
                throw new ChatGPTAuthError(ChatGPTAuthErrorCode.RefreshNotReady);
            }

            var rotated = await protocol.RotateAsync(profile.ClientId, tokens.RefreshToken ?? throw new ChatGPTAuthError(ChatGPTAuthErrorCode.ReauthRequired), token).ConfigureAwait(false);
            var next = rotated with
            {
                RefreshToken = rotated.RefreshToken ?? tokens.RefreshToken,
                Scope = rotated.Scope ?? tokens.Scope,
                IdToken = rotated.IdToken ?? tokens.IdToken,
            };

            // Persist the successor before any cancellable key lookup. Never replay the consumed token on restart.
            profile = profile with { Tokens = next, Pending = rotated.IdToken != null };
            state.Profiles[state.Active] = profile;
            Save(lease, state);
            EnsureSharing(next);
            if (profile.Pending)
            {
                await FinalizeAsync(lease, state, profile, token).ConfigureAwait(false);
            }

            if (next.ExpiresAt <= clock.GetUtcNow())
            {
                throw new ChatGPTAuthError(ChatGPTAuthErrorCode.RefreshNotReady);
            }

            return next.AccessToken;
        }
        catch (ChatGPTAuthError error) when (error.Code is ChatGPTAuthErrorCode.AccountMismatch or ChatGPTAuthErrorCode.InvalidIdToken or ChatGPTAuthErrorCode.ReauthRequired)
        {
            Disconnect(lease, state, profile);
            throw;
        }
    }

    private async Task<Profile> FinalizeAsync(IConnectionLease lease, Document state, Profile profile, CancellationToken token)
    {
        var credentials = profile.Tokens!;
        var user = await protocol.VerifyAsync(
            credentials.IdToken!,
            profile.ClientId,
            profile.Nonce,
            profile.User.Subject,
            credentials.ReceivedAt,
            true,
            token).ConfigureAwait(false);
        var verified = profile with { User = user, Pending = false };
        state.Profiles[state.Active!] = verified;
        Save(lease, state);
        return verified;
    }

    private sealed record Document(string Issuer, string? Active, Dictionary<string, Profile> Profiles);

    private sealed record Profile(string ClientId, ChatGPTAuthUser User, string Nonce, OAuthTokens? Tokens, bool Pending);
}
