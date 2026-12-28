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

internal sealed class Subscriptions<T>
{
    private readonly List<Subscription> listeners = [];

    internal bool Observed => listeners.Count != 0;

    internal IDisposable Add(Action<T> listener, Action onEmpty)
    {
        ArgumentNullException.ThrowIfNull(listener);
        var item = new Subscription(this, listener, onEmpty);
        listeners.Add(item);
        return item;
    }

    internal void Publish(T snapshot, Func<bool> current)
    {
        foreach (var item in listeners.ToArray())
        {
            if (current() && listeners.Contains(item))
            {
                try
                {
                    item.Listener(snapshot);
                }
                catch (Exception)
                {
                    // A consumer cannot change the authentication result by throwing.
                }
            }
        }
    }

    internal void Clear() => listeners.Clear();

    private sealed class Subscription(Subscriptions<T> owner, Action<T> listener, Action onEmpty) : IDisposable
    {
        internal Action<T> Listener => listener;

        public void Dispose()
        {
            lock (owner)
            {
                if (owner.listeners.Remove(this) && !owner.Observed)
                {
                    onEmpty();
                }
            }
        }
    }
}
