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

namespace Incursa.OpenAI.Auth.AspNetCore;

/// <summary>Trusted provider and application settings for a public web client.</summary>
public sealed class ChatGPTAuthAspNetCoreOptions
{
    /// <summary>Gets or sets the registered public client identifier.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Gets or sets the absolute HTTPS callback URL registered with the provider.</summary>
    public Uri? CallbackUri { get; set; }

    /// <summary>Gets or sets the trusted HTTPS issuer.</summary>
    public Uri Issuer { get; set; } = new("https://auth.openai.com");

    /// <summary>Gets or sets an optional runtime identifier to share with the provider.</summary>
    public string? HostId { get; set; }

    internal bool IsValid() =>
        !string.IsNullOrWhiteSpace(ClientId) && ClientId != ChatGPTOAuthClient.DynamicClientId &&
        ChatGPTOAuthClient.IsIssuer(Issuer) &&
        CallbackUri is { IsAbsoluteUri: true, Scheme: "https", Fragment: "", UserInfo: "", Query: "" } &&
        CallbackUri.AbsolutePath.EndsWith("/callback", StringComparison.Ordinal);
}
