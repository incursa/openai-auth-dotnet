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

/// <summary>Encrypted file storage with interprocess exclusion and same-directory atomic replacement.</summary>
public sealed class FileConnectionStore(string path, ICredentialProtector protector) : IConnectionStore
{
    private readonly string file = Path.GetFullPath(path);
    private readonly ICredentialProtector encryption = protector ?? throw new ArgumentNullException(nameof(protector));

    /// <inheritdoc/>
    public async ValueTask<IConnectionLease> OpenAsync(CancellationToken cancellationToken = default)
    {
        var folder = Path.GetDirectoryName(file)!;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(folder);
            }
            else
            {
                Directory.CreateDirectory(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            for (var attempt = 0; ; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var handle = Create(file + ".lock", FileMode.OpenOrCreate);
                    return new ConnectionLease(encryption, Read, Replace, handle.Dispose);
                }
                catch (IOException) when (attempt < 600)
                {
                    await Task.Delay(50, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.StorageInvalid);
        }
    }

    private static FileStream Create(string name, FileMode mode)
    {
        var options = new FileStreamOptions { Access = FileAccess.Write, Share = FileShare.None, Mode = mode };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(name, options);
    }

    private byte[]? Read()
    {
        try
        {
            return File.ReadAllBytes(file);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    private void Replace(byte[] data)
    {
        var temporary = file + "." + Path.GetRandomFileName();
        try
        {
            using (var stream = Create(temporary, FileMode.CreateNew))
            {
                stream.Write(data);
                stream.Flush(true);
            }

            File.Move(temporary, file, true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
