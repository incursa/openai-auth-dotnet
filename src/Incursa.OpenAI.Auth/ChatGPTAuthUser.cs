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

/// <summary>Verified display claims. Picture URLs must use HTTP or HTTPS without credentials.</summary>
public sealed record ChatGPTAuthUser
{
    /// <summary>Initializes a new instance of the <see cref="ChatGPTAuthUser"/> class.</summary>
    public ChatGPTAuthUser(string subject, string? name = null, string? picture = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        Subject = subject;
        Name = name;
        Picture = Uri.TryCreate(picture, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" && uri.UserInfo.Length == 0
            ? uri.AbsoluteUri
            : null;
    }

    /// <summary>Gets the provider subject.</summary>
    public string Subject { get; }

    /// <summary>Gets the shared display name.</summary>
    public string? Name { get; }

    /// <summary>Gets the optional image address.</summary>
    public string? Picture { get; }
}
