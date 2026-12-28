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

using System.Text.Json;
using Shouldly;
using Xunit;

public sealed class PortableTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public void ErrorWireFormatExcludesPrivateCausesAndRoundTripsAllCodes()
    {
        foreach (var code in Enum.GetValues<ChatGPTAuthErrorCode>())
        {
            var error = new ChatGPTAuthError(code, "safe", 400, "request", "field", new Exception("secret"));
            var json = JsonSerializer.Serialize(error);
            json.ShouldNotContain("secret");
            json.ShouldNotContain("stack");
            var copy = JsonSerializer.Deserialize<ChatGPTAuthError>(json)!;
            copy.Code.ShouldBe(code);
            copy.RequestId.ShouldBe("request");
            copy.Param.ShouldBe("field");
            copy.Status.ShouldBe(400);
            copy.Recovery.ShouldNotBeEmpty();
        }

        var transient = new ChatGPTAuthError(ChatGPTAuthErrorCode.ProviderUnavailable);
        transient.Retryable.ShouldBeTrue();
        transient.RequiresReauthentication.ShouldBeFalse();
        JsonSerializer.Serialize(transient).ShouldContain("provider_unavailable");
        JsonSerializer.Serialize(transient).ShouldNotContain("requestId");
        new ChatGPTAuthError(ChatGPTAuthErrorCode.AccountMismatch).RequiresReauthentication.ShouldBeTrue();
    }

    [Fact]
    public async Task SessionReadsAreAuthoritativeAndObserverFailuresAreIsolated()
    {
        var adapter = new Adapter();
        using var client = new ChatGPTAuthClient(adapter);
        var observed = new List<ChatGPTAuthClientSnapshot>();
        using var broken = client.Subscribe(_ => throw new InvalidOperationException());
        using var subscription = client.Subscribe(observed.Add);
        await client.SignInAsync(Token);
        observed.Select(s => s.Busy).ShouldBe(new[] { true, false });
        observed.Last().State.ShouldBe(ChatGPTInteraction.Complete);
        client.Session.Snapshot.Status.ShouldBe(ChatGPTAuthStatus.Unauthenticated);
        adapter.Current = new(ChatGPTAuthStatus.Authenticated, new("sub", "Taylor", "https://private:password@example.org"));
        await client.RefreshAsync(Token);
        client.Session.Snapshot.Profile!.Picture.ShouldBeNull();
        await client.SignOutAsync(Token);
        client.Session.Snapshot.Profile.ShouldBeNull();
        subscription.Dispose();
        await client.RefreshAsync(Token);
        observed.Count.ShouldBe(6);
    }

    [Fact]
    public async Task RejectsOverlappingInteractionsAndIgnoresRetiredCompletion()
    {
        var attempt = new TaskCompletionSource<ChatGPTInteraction>(TaskCreationOptions.RunContinuationsAsynchronously);
        var adapter = new Adapter { Start = () => attempt.Task };
        using var client = new ChatGPTAuthClient(adapter);
        var first = client.SignInAsync(Token);
        var pending = client.Snapshot;
        pending.State.ShouldBe(ChatGPTInteraction.Pending);
        (await Should.ThrowAsync<ChatGPTAuthError>(() => client.SignOutAsync(Token))).Code.ShouldBe(ChatGPTAuthErrorCode.InteractionPending);
        Should.Throw<ChatGPTAuthError>(() => client.Recover()).Code.ShouldBe(ChatGPTAuthErrorCode.InteractionPending);
        client.Recover(pending, true);
        Should.Throw<ChatGPTAuthError>(() => client.Recover(pending)).Code.ShouldBe(ChatGPTAuthErrorCode.StaleRecovery);
        attempt.SetResult(ChatGPTInteraction.Complete);
        await first;
        client.Snapshot.State.ShouldBe(ChatGPTInteraction.Idle);
        adapter.Reads.ShouldBe(0);
    }

    [Fact]
    public async Task SeparatesRedirectCancellationAndFailure()
    {
        var adapter = new Adapter { Start = () => Task.FromResult(ChatGPTInteraction.Redirecting) };
        using var client = new ChatGPTAuthClient(adapter);
        await client.SignInAsync(Token);
        client.Snapshot.Busy.ShouldBeTrue();
        client.Recover();
        adapter.Start = () => Task.FromResult(ChatGPTInteraction.Cancelled);
        await client.SignInAsync(Token);
        client.Snapshot.Busy.ShouldBeFalse();
        client.Snapshot.State.ShouldBe(ChatGPTInteraction.Cancelled);
        adapter.Start = () => throw new InvalidOperationException("secret");
        var error = await Should.ThrowAsync<ChatGPTAuthError>(() => client.SignInAsync(Token));
        error.Code.ShouldBe(ChatGPTAuthErrorCode.AdapterFailed);
        client.Snapshot.Error!.Message.ShouldNotContain("secret");
        adapter.Start = () => Task.FromResult(ChatGPTInteraction.Idle);
        (await Should.ThrowAsync<ChatGPTAuthError>(() => client.SignInAsync(Token))).Code.ShouldBe(ChatGPTAuthErrorCode.AdapterInvalidResult);
        client.Dispose();
        (await Should.ThrowAsync<ChatGPTAuthError>(() => client.RefreshAsync(Token))).Code.ShouldBe(ChatGPTAuthErrorCode.GroupDestroyed);
    }

    [Fact]
    public async Task SessionObservationCancelsStaleReadsAndSupportsRepeatedSubscriptions()
    {
        var pending = new TaskCompletionSource<ChatGPTAuthSession>(TaskCreationOptions.RunContinuationsAsynchronously);
        var adapter = new Adapter { Read = () => pending.Task };
        using var controller = new ChatGPTAuthSessionController(adapter);
        var results = new List<ChatGPTAuthSession>();
        using var first = controller.Subscribe(results.Add);
        using var second = controller.Subscribe(results.Add);
        adapter.Reads.ShouldBe(1);
        adapter.Read = null;
        adapter.Notify!();
        results.Count.ShouldBe(2);
        pending.SetResult(new(ChatGPTAuthStatus.Authenticated));
        await Task.Yield();
        controller.Snapshot.Status.ShouldBe(ChatGPTAuthStatus.Unauthenticated);
        first.Dispose();
        adapter.Read = () => throw new InvalidOperationException("private");
        await controller.RefreshAsync(Token);
        controller.Snapshot.Status.ShouldBe(ChatGPTAuthStatus.Error);
        results.Count.ShouldBe(4);
        second.Dispose();
        controller.Snapshot.Status.ShouldBe(ChatGPTAuthStatus.Loading);
        adapter.Notify.ShouldBeNull();
        controller.Dispose();
        controller.Snapshot.Status.ShouldBe(ChatGPTAuthStatus.Unavailable);
    }

    [Fact]
    public void ProjectsBothLabelsAcrossEveryCatalog()
    {
        ChatGPTSignInButtonModel.Locales.Count.ShouldBe(65);
        foreach (var locale in ChatGPTSignInButtonModel.Locales)
        {
            var model = ChatGPTSignInButtonModel.Create(new(locale));
            model.Lang.ShouldBe(locale);
            model.Dir.ShouldBe(locale is "ar" or "fa" or "ur" ? "rtl" : "ltr");
            model.Label.ShouldContain("ChatGPT");
            var brand = ChatGPTSignInButtonModel.Create(new(locale, "brand"));
            brand.Label.ShouldBe("ChatGPT");
            brand.AriaLabel.ShouldBe(ChatGPTSignInButtonModel.Create(new(locale, "sign-in")).Label);
            brand.AriaLabel!.ShouldContain("ChatGPT");
        }
    }

    [Theory]
    [InlineData(null, "en")]
    [InlineData("zz-ZZ", "en")]
    [InlineData("AR-eg", "ar")]
    [InlineData("fa-IR", "fa")]
    [InlineData("ur-PK", "ur")]
    [InlineData("fr-ca-u-nu-latn", "fr-CA")]
    [InlineData("pt-BR", "pt")]
    [InlineData("ja", "ja-JP")]
    [InlineData("zh-HK", "zh-HK")]
    [InlineData("zh-TW", "zh-Hant")]
    [InlineData("zh-CN", "zh")]
    public void ResolvesLocale(string? input, string expected) => ChatGPTSignInButtonModel.ResolveLocale(input).ShouldBe(expected);

    [Fact]
    public void ValidatesPresentationAndAppliesBusyAndDark()
    {
        var model = ChatGPTSignInButtonModel.Create(new("pt-PT", "sign-in", Size: "compact", Width: "full", Layout: "spread"), true, true);
        model.Label.ShouldBe("Iniciar sessão com o ChatGPT");
        model.MarkSize.ShouldBe(18);
        model.Style["width"].ShouldBe("100%");
        model.Style["background"].ShouldBe("#171717");
        model.Disabled.ShouldBeTrue();
        Should.Throw<ChatGPTAuthError>(() => ChatGPTSignInButtonModel.Create(new("ja_JP"))).Param.ShouldBe("locale");
        Should.Throw<ChatGPTAuthError>(() => ChatGPTSignInButtonModel.Create(new(Text: "unknown"))).Param.ShouldBe("text");
    }

    private sealed class Adapter : IChatGPTAuthAdapter
    {
        internal Func<Task<ChatGPTInteraction>> Start { get; set; } = () => Task.FromResult(ChatGPTInteraction.Complete);

        internal Func<Task<ChatGPTAuthSession>>? Read { get; set; }

        internal ChatGPTAuthSession Current { get; set; } = new(ChatGPTAuthStatus.Unauthenticated);

        internal int Reads { get; private set; }

        internal Action? Notify { get; private set; }

        public IDisposable Subscribe(Action changed)
        {
            Notify = changed;
            return new Handle(() => Notify = null);
        }

        public Task<ChatGPTInteraction> SignInAsync(CancellationToken cancellationToken) => Start();

        public Task SignOutAsync(CancellationToken cancellationToken)
        {
            Current = new(ChatGPTAuthStatus.Unauthenticated);
            return Task.CompletedTask;
        }

        public Task<ChatGPTAuthSession> GetSessionAsync(CancellationToken cancellationToken)
        {
            Reads++;
            return Read?.Invoke() ?? Task.FromResult(Current);
        }

        private sealed class Handle(Action remove) : IDisposable
        {
            public void Dispose() => remove();
        }
    }
}
