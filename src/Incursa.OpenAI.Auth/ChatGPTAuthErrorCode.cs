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

/// <summary>Stable failures for application recovery and wire responses.</summary>
public enum ChatGPTAuthErrorCode
{
    /// <summary>Check application configuration.</summary>
    InvalidConfiguration,

    /// <summary>Correct button options.</summary>
    InvalidPresentation,

    /// <summary>The application could not complete authentication.</summary>
    AdapterFailed,

    /// <summary>The application returned an unsupported outcome.</summary>
    AdapterInvalidResult,

    /// <summary>Navigation failed.</summary>
    NavigationFailed,

    /// <summary>The client has been disposed.</summary>
    GroupDestroyed,

    /// <summary>An interaction is already active.</summary>
    InteractionPending,

    /// <summary>The observed interaction has changed.</summary>
    StaleRecovery,

    /// <summary>The callback is missing, expired or mismatched.</summary>
    InvalidState,

    /// <summary>The user declined access.</summary>
    AccessDenied,

    /// <summary>The server returned invalid protocol data.</summary>
    InvalidResponse,

    /// <summary>The provider could not be reached.</summary>
    ProviderUnavailable,

    /// <summary>Identity verification failed.</summary>
    InvalidIdToken,

    /// <summary>The account differs from the saved profile.</summary>
    AccountMismatch,

    /// <summary>Sign in again to renew credentials.</summary>
    ReauthRequired,

    /// <summary>The provider requires a later refresh.</summary>
    RefreshNotReady,

    /// <summary>The connection store could not be opened.</summary>
    StorageInvalid,

    /// <summary>Remote revocation was not confirmed.</summary>
    RevocationFailed,
}
