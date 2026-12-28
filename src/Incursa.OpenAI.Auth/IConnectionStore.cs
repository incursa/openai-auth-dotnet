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

/// <summary>Serializes the entire credential transaction, including network calls and multiple commits.</summary>
public interface IConnectionStore
{
    /// <summary>Acquires exclusive access to the profile document until the lease is disposed.</summary>
    ValueTask<IConnectionLease> OpenAsync(CancellationToken cancellationToken = default);
}
