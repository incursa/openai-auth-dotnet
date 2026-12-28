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

/// <summary>Process-local encrypted state shared by all clients using this store instance.</summary>
public sealed class InMemoryConnectionStore(ICredentialProtector? protector = null) : IConnectionStore
{
    private readonly SemaphoreSlim gate = new(1);
    private readonly ICredentialProtector encryption = protector ?? new AesCredentialProtector(RandomNumberGenerator.GetBytes(32));
    private byte[]? data;

    /// <inheritdoc/>
    public async ValueTask<IConnectionLease> OpenAsync(CancellationToken cancellationToken = default)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new ConnectionLease(encryption, () => data, value => data = value, () => gate.Release());
    }
}
