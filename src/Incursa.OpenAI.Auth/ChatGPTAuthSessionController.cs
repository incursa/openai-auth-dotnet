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

/// <summary>Observes the application session and rejects late results from superseded reads.</summary>
public sealed class ChatGPTAuthSessionController(IChatGPTAuthAdapter? adapter = null) : IDisposable
{
    private readonly Subscriptions<ChatGPTAuthSession> listeners = new();
    private CancellationTokenSource? reading;
    private IDisposable? observation;
    private bool disposed;
    private long generation;
    private volatile ChatGPTAuthSession snapshot = new(adapter == null ? ChatGPTAuthStatus.Unavailable : ChatGPTAuthStatus.Loading);

    /// <summary>Gets the most recent session, independently of interaction state.</summary>
    public ChatGPTAuthSession Snapshot => snapshot;

    /// <summary>Starts observation on first subscription and releases it after the last disposal.</summary>
    public IDisposable Subscribe(Action<ChatGPTAuthSession> listener)
    {
        lock (listeners)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var first = !listeners.Observed;
            var subscription = listeners.Add(listener, Stop);
            if (first && adapter != null)
            {
                var notified = false;
                var version = ++generation;
                try
                {
                    var handle = adapter.Subscribe(() =>
                    {
                        lock (listeners)
                        {
                            if (version == generation)
                            {
                                notified = true;
                                _ = RefreshAsync();
                            }
                        }
                    });
                    if (version != generation)
                    {
                        handle?.Dispose();
                    }
                    else
                    {
                        observation = handle;
                        if (!notified && reading == null)
                        {
                            _ = RefreshAsync();
                        }
                    }
                }
                catch (Exception)
                {
                    Stop();
                    Publish(new(ChatGPTAuthStatus.Error));
                }
            }

            return subscription;
        }
    }

    /// <summary>Invalidates older reads and requests a fresh authoritative session.</summary>
    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        using var request = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        lock (listeners)
        {
            if (disposed || adapter == null)
            {
                return;
            }

            var previous = reading;
            reading = request;
            Cancel(previous);
            if (reading != request)
            {
                return;
            }

            Publish(new(ChatGPTAuthStatus.Loading));
        }

        ChatGPTAuthSession result;
        try
        {
            request.Token.ThrowIfCancellationRequested();
            result = await adapter.GetSessionAsync(request.Token).WaitAsync(request.Token).ConfigureAwait(false);
            if (result.Status is not (ChatGPTAuthStatus.Authenticated or ChatGPTAuthStatus.Unauthenticated))
            {
                result = new(ChatGPTAuthStatus.Error);
            }
        }
        catch (Exception)
        {
            result = new(ChatGPTAuthStatus.Error);
        }

        lock (listeners)
        {
            if (reading == request)
            {
                reading = null;
                Publish(result);
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (listeners)
        {
            disposed = true;
            Stop();
            listeners.Clear();
        }
    }

    private static void Cancel(CancellationTokenSource? source)
    {
        try
        {
            source?.Cancel();
        }
        catch (AggregateException)
        {
            // An adapter cancellation callback failed after its read was retired.
        }
    }

    private void Stop()
    {
        var version = ++generation;
        var source = observation;
        var pending = reading;
        observation = null;
        reading = null;
        Cancel(pending);
        try
        {
            source?.Dispose();
        }
        catch (Exception)
        {
            // External cleanup must not prevent invalidation.
        }

        if (version == generation)
        {
            Publish(new(disposed || adapter == null ? ChatGPTAuthStatus.Unavailable : ChatGPTAuthStatus.Loading));
        }
    }

    private void Publish(ChatGPTAuthSession value)
    {
        if (snapshot != value)
        {
            snapshot = value;
            listeners.Publish(value, () => ReferenceEquals(snapshot, value));
        }
    }
}
