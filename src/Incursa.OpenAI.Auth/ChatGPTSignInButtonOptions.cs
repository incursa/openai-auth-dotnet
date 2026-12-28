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

/// <summary>Visual choices for a renderer. Text accepts continue, sign-in or brand.</summary>
public sealed record ChatGPTSignInButtonOptions(
    string? Locale = null,
    string Text = "continue",
    string Appearance = "auto",
    string Size = "standard",
    string Width = "content",
    string Variant = "outlined",
    string Layout = "inline",
    bool Disabled = false,
    string? Id = null,
    string? TestId = null);
