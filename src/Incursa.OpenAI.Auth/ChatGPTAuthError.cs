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

using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>An authentication failure with safe, serializable diagnostic fields.</summary>
[JsonConverter(typeof(ChatGPTAuthError.Converter))]
public sealed class ChatGPTAuthError : Exception
{
    /// <summary>Initializes a new instance of the <see cref="ChatGPTAuthError"/> class. Supply only public text in the message and identifiers.</summary>
    public ChatGPTAuthError(ChatGPTAuthErrorCode code, string? message = null, int? status = null, string? requestId = null, string? param = null, Exception? cause = null)
        : base(message ?? DefaultMessage(code), cause)
    {
        Code = code;
        Status = status;
        RequestId = requestId;
        Param = param;
    }

    /// <summary>Gets the failure category.</summary>
    public ChatGPTAuthErrorCode Code { get; }

    /// <summary>Gets the provider HTTP status, if known.</summary>
    public int? Status { get; }

    /// <summary>Gets the public request identifier.</summary>
    public string? RequestId { get; }

    /// <summary>Gets the parameter needing attention.</summary>
    public string? Param { get; }

    /// <summary>Gets a value indicating whether a later attempt may succeed.</summary>
    public bool Retryable => Code is ChatGPTAuthErrorCode.ProviderUnavailable or ChatGPTAuthErrorCode.RefreshNotReady
        or ChatGPTAuthErrorCode.AdapterFailed or ChatGPTAuthErrorCode.AdapterInvalidResult or ChatGPTAuthErrorCode.NavigationFailed;

    /// <summary>Gets a value indicating whether to initiate a fresh login.</summary>
    public bool RequiresReauthentication => Code is ChatGPTAuthErrorCode.ReauthRequired or ChatGPTAuthErrorCode.AccountMismatch
        or ChatGPTAuthErrorCode.InvalidIdToken or ChatGPTAuthErrorCode.InvalidState;

    /// <summary>Gets guidance for the host application.</summary>
    public string Recovery => Code switch
    {
        ChatGPTAuthErrorCode.AccountMismatch => "Sign in with the original account or choose another profile.",
        ChatGPTAuthErrorCode.InteractionPending or ChatGPTAuthErrorCode.StaleRecovery => "Check the current interaction before recovering.",
        ChatGPTAuthErrorCode.StorageInvalid => "Restore the original key and saved connection file.",
        ChatGPTAuthErrorCode.AccessDenied => "Restart sign-in when ready.",
        ChatGPTAuthErrorCode.RevocationFailed => "Check connected applications in your account settings.",
        _ when RequiresReauthentication => "Sign in again.",
        _ when Retryable => "Try again later.",
        _ => "Check the application configuration.",
    };

    private static string DefaultMessage(ChatGPTAuthErrorCode code) => code switch
    {
        ChatGPTAuthErrorCode.InvalidState => "The sign-in request is invalid or expired.",
        ChatGPTAuthErrorCode.InvalidIdToken => "Identity verification failed.",
        ChatGPTAuthErrorCode.AccountMismatch => "The account does not match this profile.",
        ChatGPTAuthErrorCode.ProviderUnavailable => "The identity provider is temporarily unavailable.",
        ChatGPTAuthErrorCode.AccessDenied => "Access was denied.",
        ChatGPTAuthErrorCode.InteractionPending => "Another interaction is in progress.",
        ChatGPTAuthErrorCode.RefreshNotReady => "The refresh window has not opened.",
        ChatGPTAuthErrorCode.StorageInvalid => "Saved credentials could not be accessed.",
        ChatGPTAuthErrorCode.ReauthRequired => "A new sign-in is required.",
        ChatGPTAuthErrorCode.InvalidPresentation => "A button option is invalid.",
        ChatGPTAuthErrorCode.InvalidConfiguration => "An authentication option is invalid.",
        _ => "Authentication could not be completed.",
    };

    internal sealed class Converter : JsonConverter<ChatGPTAuthError>
    {
        public override ChatGPTAuthError Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            using var document = JsonDocument.ParseValue(ref reader);
            var root = document.RootElement;
            string? Get(string name) => root.TryGetProperty(name, out var value) ? value.GetString() : null;
            foreach (var code in Enum.GetValues<ChatGPTAuthErrorCode>())
            {
                if (Get("code") == WireName(code))
                {
                    return new(code, Get("message"), root.TryGetProperty("status", out var status) ? status.GetInt32() : null, Get("requestId"), Get("param"));
                }
            }

            throw new JsonException();
        }

        public override void Write(Utf8JsonWriter writer, ChatGPTAuthError value, JsonSerializerOptions options)
        {
            writer.WriteStartObject();
            writer.WriteString("code", WireName(value.Code));
            writer.WriteString("message", value.Message);
            writer.WriteBoolean("retryable", value.Retryable);
            if (value.Status is int status)
            {
                writer.WriteNumber("status", status);
            }

            if (value.RequestId != null)
            {
                writer.WriteString("requestId", value.RequestId);
            }

            if (value.Param != null)
            {
                writer.WriteString("param", value.Param);
            }

            writer.WriteEndObject();
        }

        private static string WireName(ChatGPTAuthErrorCode code) => JsonNamingPolicy.SnakeCaseLower.ConvertName(code.ToString());
    }
}
