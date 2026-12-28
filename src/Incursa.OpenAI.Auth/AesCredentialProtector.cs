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

/// <summary>AES-256-GCM protection with an application-owned key stored separately from the document.</summary>
public sealed class AesCredentialProtector : ICredentialProtector, IDisposable
{
    private readonly byte[] secret;
    private bool disposed;

    /// <summary>Initializes a new instance of the <see cref="AesCredentialProtector"/> class using 32 random key bytes.</summary>
    public AesCredentialProtector(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
        {
            throw new ArgumentException("A 256-bit key is required.", nameof(key));
        }

        secret = key.ToArray();
    }

    /// <inheritdoc/>
    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        var output = new byte[28 + plaintext.Length];
        var nonce = output.AsSpan(0, 12);
        RandomNumberGenerator.Fill(nonce);
        using var cipher = CreateCipher();
        cipher.Encrypt(nonce, plaintext, output.AsSpan(28), output.AsSpan(12, 16), "Incursa.OpenAI.Auth.v1"u8);
        return output;
    }

    /// <inheritdoc/>
    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.Length < 28)
        {
            throw new CryptographicException();
        }

        var result = new byte[ciphertext.Length - 28];
        using var cipher = CreateCipher();
        cipher.Decrypt(ciphertext[..12], ciphertext[28..], ciphertext[12..28], result, "Incursa.OpenAI.Auth.v1"u8);
        return result;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (secret)
        {
            disposed = true;
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private AesGcm CreateCipher()
    {
        lock (secret)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return new AesGcm(secret, 16);
        }
    }
}
