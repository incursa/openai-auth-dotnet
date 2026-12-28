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

/// <summary>Coordinates one interaction at a time and exposes a separate verified session.</summary>
public sealed class ChatGPTAuthClient(IChatGPTAuthAdapter adapter) : IDisposable
{
    private readonly Subscriptions<ChatGPTAuthClientSnapshot> listeners = new();
    private volatile ChatGPTAuthClientSnapshot snapshot = new(false, ChatGPTInteraction.Idle);
    private bool disposed;
    private long generation;

    /// <summary>Gets the current interaction snapshot.</summary>
    public ChatGPTAuthClientSnapshot Snapshot => snapshot;

    /// <summary>Gets the application session observer.</summary>
    public ChatGPTAuthSessionController Session { get; } = new(adapter ?? throw new ArgumentNullException(nameof(adapter)));

    /// <summary>Registers a synchronous observer. Dispose the result to unsubscribe.</summary>
    public IDisposable Subscribe(Action<ChatGPTAuthClientSnapshot> listener)
    {
        lock (listeners)
        {
            EnsureLive();
            return listeners.Add(listener, () => { });
        }
    }

    /// <summary>Starts delegated sign-in and re-reads the session after completion.</summary>
    public Task SignInAsync(CancellationToken cancellationToken = default) => RunAsync(adapter.SignInAsync, cancellationToken);

    /// <summary>Ends the application session and re-reads it.</summary>
    public Task SignOutAsync(CancellationToken cancellationToken = default) => RunAsync(
        async token =>
        {
            await adapter.SignOutAsync(token).ConfigureAwait(false);
            return ChatGPTInteraction.Complete;
        },
        cancellationToken);

    /// <summary>Coordinates a manual session read with other interactions.</summary>
    public Task RefreshAsync(CancellationToken cancellationToken = default) => RunAsync(null, cancellationToken);

    /// <summary>Retires a reconciled interaction without cancelling external authentication.</summary>
    public void Recover(ChatGPTAuthClientSnapshot? expectedState = null, bool abandonPending = false)
    {
        lock (listeners)
        {
            EnsureLive();
            if (expectedState != null && !ReferenceEquals(snapshot, expectedState))
            {
                throw new ChatGPTAuthError(ChatGPTAuthErrorCode.StaleRecovery);
            }

            if (snapshot.State == ChatGPTInteraction.Pending && !abandonPending)
            {
                throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InteractionPending);
            }

            if (snapshot.State != ChatGPTInteraction.Idle)
            {
                generation++;
                Publish(new(false, ChatGPTInteraction.Idle));
            }
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (listeners)
        {
            if (disposed)
            {
                return;
            }

            disposed = true;
            generation++;
            Publish(new(false, ChatGPTInteraction.Idle));
            listeners.Clear();
        }

        Session.Dispose();
    }

    private async Task RunAsync(Func<CancellationToken, Task<ChatGPTInteraction>>? operation, CancellationToken token)
    {
        long version;
        lock (listeners)
        {
            EnsureLive();
            if (snapshot.Busy)
            {
                throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InteractionPending);
            }

            version = ++generation;
            Publish(new(true, ChatGPTInteraction.Pending));
            if (version != generation)
            {
                return;
            }
        }

        var state = ChatGPTInteraction.Complete;
        ChatGPTAuthError? error = null;
        try
        {
            token.ThrowIfCancellationRequested();
            if (operation != null)
            {
                state = await operation(token).ConfigureAwait(false);
                if (state is not (ChatGPTInteraction.Complete or ChatGPTInteraction.Cancelled or ChatGPTInteraction.Redirecting))
                {
                    throw new ChatGPTAuthError(ChatGPTAuthErrorCode.AdapterInvalidResult);
                }
            }

            if (state == ChatGPTInteraction.Complete && version == Interlocked.Read(ref generation))
            {
                await Session.RefreshAsync(token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            state = ChatGPTInteraction.Cancelled;
            throw;
        }
        catch (Exception ex)
        {
            state = ChatGPTInteraction.Error;
            error = ex is ChatGPTAuthError failure ? new(failure.Code) : new(ChatGPTAuthErrorCode.AdapterFailed);
            throw error;
        }
        finally
        {
            lock (listeners)
            {
                if (version == generation)
                {
                    Publish(new(state == ChatGPTInteraction.Redirecting, state, error));
                }
            }
        }
    }

    private void EnsureLive()
    {
        if (disposed)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.GroupDestroyed);
        }
    }

    private void Publish(ChatGPTAuthClientSnapshot value)
    {
        snapshot = value;
        listeners.Publish(value, () => ReferenceEquals(snapshot, value));
    }
}
