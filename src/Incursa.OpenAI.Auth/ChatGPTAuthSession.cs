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

/// <summary>An application session or transient read state. Only authenticated sessions may carry a profile.</summary>
public sealed record ChatGPTAuthSession
{
    /// <summary>Initializes a new instance of the <see cref="ChatGPTAuthSession"/> class.</summary>
    public ChatGPTAuthSession(ChatGPTAuthStatus status, ChatGPTAuthUser? profile = null)
    {
        Status = status;
        Profile = status == ChatGPTAuthStatus.Authenticated ? profile : null;
    }

    /// <summary>Gets the current session status.</summary>
    public ChatGPTAuthStatus Status { get; }

    /// <summary>Gets the linked profile when shared.</summary>
    public ChatGPTAuthUser? Profile { get; }
}
