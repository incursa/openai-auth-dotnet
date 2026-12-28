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

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Shouldly;
using Xunit;

public sealed class LocalClientTests : IDisposable
{
    private static readonly Uri Callback = new("http://127.0.0.1:54321/signin");
    private readonly MockProvider provider = new();
    private readonly InMemoryConnectionStore store = new();
    private readonly HttpClient http;

    public LocalClientTests()
    {
        http = new(provider);
    }

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RotatesOnceAcrossConcurrentClientsAndRevokesTheSuccessor()
    {
        var client = Create();
        await client.SignInAsync("first", Callback, provider.BrowserAsync, Token);
        var snapshot = JsonSerializer.Serialize(await client.GetSnapshotAsync(Token));
        snapshot.ShouldNotContain("access-");
        snapshot.ShouldNotContain("rotate-");
        snapshot.ShouldNotContain("issued-client");
        provider.Clock.Advance(3580);
        var tokens = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Create().GetAccessTokenAsync(Token)));
        tokens.Distinct().Single().ShouldBe("access-1");
        provider.Rotations.ShouldBe(1);
        provider.LastRefresh.ShouldBe("rotate-0");
        (await client.SignOutAsync(Token)).ShouldBeTrue();
        provider.Revoked.ShouldBe("rotate-1");
        (await client.GetSnapshotAsync(Token)).Profiles.Single().Connected.ShouldBeFalse();
        await Expect(ChatGPTAuthErrorCode.ReauthRequired, () => client.GetAccessTokenAsync(Token));
    }

    [Fact]
    public async Task RecoversEncryptedCheckpointAfterRestartWithoutReplayingTheGrant()
    {
        var folder = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        var path = Path.Combine(folder, "connections.bin");
        using var key = new AesCredentialProtector(RandomNumberGenerator.GetBytes(32));
        ChatGPTLocalClient Restart() => Create(new FileConnectionStore(path, key));
        try
        {
            await Restart().SignInAsync("personal", Callback, provider.BrowserAsync, Token);
            provider.KeysOffline = true;
            await Expect(ChatGPTAuthErrorCode.ProviderUnavailable, () => Restart().RefreshAsync(Token));
            var profile = (await Restart().GetSnapshotAsync(Token)).Profiles.Single();
            profile.PendingVerification.ShouldBeTrue();
            profile.Connected.ShouldBeFalse();
            await Expect(ChatGPTAuthErrorCode.ProviderUnavailable, () => Restart().GetAccessTokenAsync(Token));
            var bytes = await File.ReadAllBytesAsync(path, Token);
            var raw = Encoding.UTF8.GetString(bytes);
            raw.ShouldNotContain("rotate-1");
            raw.ShouldNotContain("personal");
            raw.ShouldNotContain("account-one");
            if (!OperatingSystem.IsWindows())
            {
                File.GetUnixFileMode(path).ShouldBe(UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            using var wrong = new AesCredentialProtector(RandomNumberGenerator.GetBytes(32));
            await Expect(ChatGPTAuthErrorCode.StorageInvalid, () => Create(new FileConnectionStore(path, wrong)).GetSnapshotAsync(Token));
            (await File.ReadAllBytesAsync(path, Token)).ShouldBe(bytes);
            provider.KeysOffline = false;
            provider.Clock.Advance(600);
            (await Restart().GetAccessTokenAsync(Token)).ShouldBe("access-1");
            provider.Rotations.ShouldBe(1);
            (await Restart().GetSnapshotAsync(Token)).Profiles.Single().PendingVerification.ShouldBeFalse();
            await Restart().RefreshAsync(Token);
            provider.LastRefresh.ShouldBe("rotate-1");
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Fact]
    public async Task KeepsProfilesSeparateAndRejectsChangedSubject()
    {
        var client = Create();
        await client.SignInAsync("one", Callback, provider.BrowserAsync, Token);
        provider.Subject = "account-two";
        await client.SignInAsync("two", Callback, provider.BrowserAsync, Token);
        await Expect(ChatGPTAuthErrorCode.AccountMismatch, () => client.SignInAsync("one", Callback, provider.BrowserAsync, Token));
        (await client.GetSnapshotAsync(Token)).ActiveProfile.ShouldBe("two");
        await client.SwitchProfileAsync("one", Token);
        await Expect(ChatGPTAuthErrorCode.AccountMismatch, () => client.RefreshAsync(Token));
        var snapshot = await client.GetSnapshotAsync(Token);
        snapshot.Profiles.Single(p => p.Id == "one").Connected.ShouldBeFalse();
        snapshot.Profiles.Single(p => p.Id == "two").Connected.ShouldBeTrue();
        await client.SwitchProfileAsync("two", Token);
        (await client.GetAccessTokenAsync(Token)).ShouldBe("access-0");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RespectsEarliestRefreshEvenWhenExpired(bool numeric)
    {
        var time = provider.Clock.GetUtcNow().AddSeconds(120);
        provider.Earliest = numeric ? time.ToUnixTimeSeconds() : time.ToString("O");
        provider.Lifetime = 60;
        provider.IncludeRefreshIdentity = false;
        var client = Create();
        await client.SignInAsync("one", Callback, provider.BrowserAsync, Token);
        await Expect(ChatGPTAuthErrorCode.RefreshNotReady, () => client.RefreshAsync(Token));
        (await client.GetAccessTokenAsync(Token)).ShouldBe("access-0");
        provider.Clock.Advance(90);
        await Expect(ChatGPTAuthErrorCode.RefreshNotReady, () => client.GetAccessTokenAsync(Token));
        provider.Rotations.ShouldBe(0);
        provider.Clock.Advance(30);
        (await client.GetAccessTokenAsync(Token)).ShouldBe("access-1");
    }

    [Fact]
    public async Task RejectsARefreshBoundToAnotherAuthorization()
    {
        var client = Create();
        await client.SignInAsync("one", Callback, provider.BrowserAsync, Token);
        provider.RefreshNonce = "different";
        await Expect(ChatGPTAuthErrorCode.InvalidIdToken, () => client.RefreshAsync(Token));
        await Expect(ChatGPTAuthErrorCode.ReauthRequired, () => client.GetAccessTokenAsync(Token));
    }

    [Fact]
    public async Task DisconnectClearsPendingCredentialsAndRevokesTheCheckpoint()
    {
        var client = Create();
        await client.SignInAsync("one", Callback, provider.BrowserAsync, Token);
        provider.KeysOffline = true;
        await Expect(ChatGPTAuthErrorCode.ProviderUnavailable, () => Create().RefreshAsync(Token));
        (await client.SignOutAsync(Token)).ShouldBeTrue();
        provider.Revoked.ShouldBe("rotate-1");
        (await client.GetSnapshotAsync(Token)).Profiles.Single().PendingVerification.ShouldBeFalse();
    }

    [Fact]
    public async Task RevocationFailureDoesNotRestoreLocalCredentials()
    {
        var client = Create();
        await client.SignInAsync("one", Callback, provider.BrowserAsync, Token);
        provider.RejectRevocation = true;
        (await client.SignOutAsync(Token)).ShouldBeFalse();
        await Expect(ChatGPTAuthErrorCode.ReauthRequired, () => client.GetAccessTokenAsync(Token));
    }

    [Fact]
    public async Task InvalidGrantRetiresOldCredentials()
    {
        var client = Create();
        await client.SignInAsync("one", Callback, provider.BrowserAsync, Token);
        provider.DenyRefresh = true;
        await Expect(ChatGPTAuthErrorCode.ReauthRequired, () => client.RefreshAsync(Token));
        await Expect(ChatGPTAuthErrorCode.ReauthRequired, () => client.RefreshAsync(Token));
        provider.Rotations.ShouldBe(1);
    }

    [Fact]
    public async Task RequiresSharingPermissionAndExactCallback()
    {
        var client = Create();
        await Expect(ChatGPTAuthErrorCode.InvalidState, () => client.SignInAsync("one", Callback, (_, _) => Task.FromResult(new Uri("https://other.example/")), Token));
        provider.Scope = "openid";
        await Expect(ChatGPTAuthErrorCode.ReauthRequired, () => client.SignInAsync("one", Callback, provider.BrowserAsync, Token));
        (await client.GetSnapshotAsync(Token)).Profiles.ShouldBeEmpty();
    }

    [Fact]
    public async Task InMemoryStoreSerializesLeasesAndRejectsTampering()
    {
        using var key = new AesCredentialProtector(RandomNumberGenerator.GetBytes(32));
        var ciphertext = key.Protect("private"u8);
        ciphertext[^1] ^= 1;
        Should.Throw<CryptographicException>(() => key.Unprotect(ciphertext));
        using var lease = await store.OpenAsync(Token);
        lease.Commit("test"u8);
        using var cancelled = new CancellationTokenSource();
        var blocked = store.OpenAsync(cancelled.Token).AsTask();
        blocked.IsCompleted.ShouldBeFalse();
        await cancelled.CancelAsync();
        await Should.ThrowAsync<OperationCanceledException>(() => blocked);
        Encoding.UTF8.GetString(lease.Read()!).ShouldBe("test");
    }

    public void Dispose() => http.Dispose();

    private static async Task Expect(ChatGPTAuthErrorCode code, Func<Task> operation) =>
        (await Should.ThrowAsync<ChatGPTAuthError>(operation)).Code.ShouldBe(code);

    private ChatGPTLocalClient Create(IConnectionStore? storage = null) =>
        new(http, storage ?? store, new("Demo", Issuer: MockProvider.Issuer), provider.Clock);
}
