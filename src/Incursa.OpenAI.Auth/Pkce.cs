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
using System.Text;
using Microsoft.IdentityModel.Tokens;

/// <summary>RFC 7636 S256 helpers and independent random values for state and nonce.</summary>
public static class Pkce
{
    /// <summary>Creates a 256-bit base64url value suitable for a verifier, state or nonce.</summary>
    public static string Generate() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    /// <summary>Computes the unpadded base64url challenge for an RFC 7636 verifier.</summary>
    public static string Challenge(string verifier)
    {
        if (verifier.Length is < 43 or > 128 || verifier.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '.' or '_' or '~')))
        {
            throw new ArgumentException("Invalid PKCE verifier.", nameof(verifier));
        }

        return Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
    }

    /// <summary>Checks a verifier against an S256 challenge.</summary>
    public static bool Verify(string verifier, string challenge) => Matches(Challenge(verifier), challenge);

    internal static bool Matches(string expected, string? actual) => actual != null &&
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(actual));
}
