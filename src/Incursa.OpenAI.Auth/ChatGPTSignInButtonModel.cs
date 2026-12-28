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
using System.Text.RegularExpressions;

/// <summary>Localized label, accessibility and style attributes for host rendering.</summary>
public sealed record ChatGPTSignInButtonModel(
    string Label,
    string? AriaLabel,
    string Lang,
    string Dir,
    bool Disabled,
    bool Busy,
    string? Id,
    [property: JsonPropertyName("data-testid")] string? TestId,
    int MarkSize,
    IReadOnlyDictionary<string, string> Style)
{
    private static readonly Dictionary<string, Copy> Catalog = Load();

    /// <summary>Gets all supported catalog tags.</summary>
    public static IReadOnlyCollection<string> Locales => Catalog.Keys;

    /// <summary>Resolves a language tag by exact match, script, language and finally English.</summary>
    public static string ResolveLocale(string? locale)
    {
        if (locale == null)
        {
            return "en";
        }

        const string pattern = @"\A[a-z]{2,3}(?:-[a-z]{4})?(?:-[a-z]{2}|-[0-9]{3})?(?:-(?:[a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*(?:-[0-9a-wy-z](?:-[a-z0-9]{2,8})+)*(?:-x(?:-[a-z0-9]{1,8})+)?\z";
        if (locale.Length > 255 || !Regex.IsMatch(locale, pattern, RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidPresentation, param: "locale");
        }

        var parts = locale.ToLowerInvariant().Split('-').TakeWhile(p => p.Length > 1).ToArray();
        var tag = string.Join('-', parts);
        var exact = Locales.FirstOrDefault(key => key.Equals(tag, StringComparison.OrdinalIgnoreCase));
        if (exact != null)
        {
            return exact;
        }

        var language = parts[0] switch
        {
            "in" => "id",
            "tl" => "fil",
            _ => parts[0],
        };
        if (language == "zh" && (parts.Contains("hant") || (!parts.Contains("hans") && parts.Any(p => p is "tw" or "mo" or "hk"))))
        {
            return "zh-Hant";
        }

        return Catalog.ContainsKey(language) ? language : Locales.FirstOrDefault(key => key.Split('-')[0] == language) ?? "en";
    }

    /// <summary>Resolves writing direction from the selected catalog.</summary>
    public static string ResolveDirection(string? locale) => ResolveLocale(locale) is "ar" or "fa" or "ur" ? "rtl" : "ltr";

    /// <summary>Builds a button for the current interaction and color scheme.</summary>
    public static ChatGPTSignInButtonModel Create(ChatGPTSignInButtonOptions? options = null, bool busy = false, bool dark = false)
    {
        var visual = options ?? new();
        Validate("text", visual.Text, "continue", "sign-in", "brand");
        Validate("appearance", visual.Appearance, "auto", "dark", "light");
        Validate("size", visual.Size, "standard", "compact");
        Validate("width", visual.Width, "content", "full");
        Validate("variant", visual.Variant, "button", "contained", "outlined");
        Validate("layout", visual.Layout, "inline", "spread");
        var locale = ResolveLocale(visual.Locale);
        var direction = ResolveDirection(locale);
        var copy = Catalog[locale];
        var label = visual.Text switch
        {
            "brand" => "ChatGPT",
            "sign-in" => copy.SignIn,
            _ => copy.Continue,
        };
        var compact = visual.Size == "compact";
        var spread = visual.Layout == "spread";
        var mark = compact ? 18 : 20;
        var disabled = busy || visual.Disabled;
        dark = visual.Appearance == "dark" || (visual.Appearance == "auto" && dark);
        var border = visual.Variant == "contained" ? "transparent" : dark ? "#525252" : "#d4d4d4";
        var style = new Dictionary<string, string>
        {
            ["boxSizing"] = "border-box",
            ["display"] = spread ? "inline-grid" : "inline-flex",
            ["direction"] = direction,
            ["alignItems"] = "center",
            ["justifyContent"] = "center",
            ["gap"] = "10px",
            ["fontFamily"] = FontFamily(locale),
            ["fontWeight"] = "500",
            ["lineHeight"] = compact ? "1.5384615384615385" : "1.4285714285714286",
            ["whiteSpace"] = "normal",
            ["borderRadius"] = "8px",
            ["fontSize"] = compact ? "0.8125rem" : "0.875rem",
            ["minHeight"] = compact ? "36px" : "44px",
            ["padding"] = compact ? "7px 12px" : "11px 16px",
            ["width"] = visual.Width == "full" ? "100%" : "auto",
            ["background"] = dark ? "#171717" : "#ffffff",
            ["color"] = dark ? "#ffffff" : "#171717",
            ["border"] = $"1px solid {border}",
            ["opacity"] = disabled ? "0.6" : "1",
        };
        if (spread)
        {
            style["alignContent"] = "center";
            style["gridTemplateColumns"] = $"minmax({mark}px, 1fr) minmax(0, auto) minmax({mark}px, 1fr)";
        }

        return new(label, visual.Text == "brand" ? copy.SignIn : null, locale, direction, disabled, busy, visual.Id, visual.TestId, mark, style.AsReadOnly());
    }

    private static void Validate(string name, string value, params string[] choices)
    {
        if (!choices.Contains(value))
        {
            throw new ChatGPTAuthError(ChatGPTAuthErrorCode.InvalidPresentation, param: name);
        }
    }

    private static string FontFamily(string locale)
    {
        var fallback = locale switch
        {
            "am" => @"""Noto Sans Ethiopic"", Nyala",
            "ar" => @"""Noto Sans Arabic"", Tahoma",
            "bn" => @"""Noto Sans Bengali"", Vrinda",
            "fa" => @"""Noto Sans Arabic"", Tahoma",
            "gu" => @"""Noto Sans Gujarati"", Shruti",
            "hi" => @"""Noto Sans Devanagari"", Mangal",
            "hy" => @"""Noto Sans Armenian"", Sylfaen",
            "ja-JP" => @"""Hiragino Kaku Gothic ProN"", ""Yu Gothic"", Meiryo, ""Noto Sans JP""",
            "ka" => @"""Noto Sans Georgian"", Sylfaen",
            "kn" => @"""Noto Sans Kannada"", Tunga",
            "ml" => @"""Noto Sans Malayalam"", Kartika",
            "my" => @"""Noto Sans Myanmar"", ""Myanmar Text""",
            "ta" => @"""Noto Sans Tamil"", Latha",
            "th" => @"""Noto Sans Thai"", Tahoma",
            "zh" => @"""PingFang SC"", ""Microsoft YaHei"", ""Noto Sans SC""",
            "zh-HK" => @"""PingFang HK"", ""Microsoft JhengHei"", ""Noto Sans TC""",
            "zh-Hant" => @"""PingFang TC"", ""Microsoft JhengHei"", ""Noto Sans TC""",
            _ => null,
        };
        return fallback == null ? "Arial, Helvetica, sans-serif" : $"Arial, Helvetica, {fallback}, sans-serif";
    }

    private static Dictionary<string, Copy> Load()
    {
        using var stream = typeof(ChatGPTSignInButtonModel).Assembly.GetManifestResourceStream("Incursa.OpenAI.Auth.ButtonCopy.json");
        return JsonSerializer.Deserialize<Dictionary<string, Copy>>(stream!, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
    }

    private sealed record Copy(string Continue, string SignIn);
}
