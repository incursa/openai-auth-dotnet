# Upstream baseline

The local reference checkouts were inspected on their `main` branches. The commit dates include the original UTC offsets.

| Repository | Commit | Branch | Commit date | License |
| --- | --- | --- | --- | --- |
| [openai/auth-javascript](https://github.com/openai/auth-javascript) | `39f0c91e9c3ffae71a64469fb1ce0d9542e6a837` | `main` | `2026-11-18T12:55:22-08:00` | Apache-2.0 |
| [openai/sign-in-with-chatgpt-devkit](https://github.com/openai/sign-in-with-chatgpt-devkit) | `0a36fefeb913055c8c7a1a29b63d82b96b2e841a` | `main` | `2026-10-07T09:37:23-07:00` | SIGN-IN WITH CHATGPT DEVKIT NONCOMMERCIAL LICENSE Version 1.0 |

**Commercial-use boundary.** The devkit license grants no commercial-use rights. Commercial use of OpenAI's devkit contribution requires a separate written agreement with OpenAI. Treat it solely as a behavioral reference here. Keep its source, documentation, examples, builds and branded assets out of the Apache-licensed distribution. No trademark or product entitlement is implied by this translation.

## Translation map

| Baseline or specification | .NET surface | Adaptation |
| --- | --- | --- |
| `@openai/auth` types and error | `ChatGPTAuthSession`, `ChatGPTAuthUser`, `IChatGPTAuthAdapter`, `ChatGPTAuthError` | The user represents a linked display profile. JSON errors omit exception causes and stack traces. A typed code adds recovery guidance. |
| `@openai/auth/client` interaction lifecycle | `ChatGPTAuthClient`, `ChatGPTAuthClientSnapshot` | Tasks and cancellation tokens coordinate delegated login, logout and refresh. Recovery compares snapshot identity. A redirect stays busy until reconciled. |
| `SessionController` and session utilities | `ChatGPTAuthSessionController` | Disposable observations and invalidation retire stale reads. Hosts handle focus and navigation events. |
| Button presentation, locale resolution, shared typography | `ChatGPTSignInButtonModel`, `ChatGPTSignInButtonOptions` | Hosts render text, direction, accessible label, mark dimensions and visual styles. Font names are local preferences. |
| `localization/locales/*.json` | Embedded `ButtonCopy.json` | The file stem is the locale key. Preserve the literal `defaultMessage` values for `siwc.button.continue` and `siwc.button.signIn` as `continue` and `signIn`. The baseline contains 65 pairs. |
| OAuth 2.0, RFC 7636, RFC 7591, RFC 7009, OpenID Connect Discovery and Core, JWKS | `Pkce`, `ChatGPTOAuthClient` | Independent implementation using HTTP, .NET cryptography and Microsoft IdentityModel. Supports the provider's callback registration convention, optional host identifier and direct sharing scope. |
| Local connection behavior | `ChatGPTLocalClient`, `IConnectionStore`, `ICredentialProtector` | Independent encrypted document format. Exclusive leases cover rotation, checkpoint and verification. The caller owns the system browser, loopback server and key management. |
| ASP.NET Core hosting | `AddChatGPTAuth`, `MapChatGPTAuthEndpoints`, `IChatGPTAuthSessionAccessor` | Uses a browser-bound Data Protection ticket, a dedicated cookie scheme, claims and minimal API routes. |

## Intentional omissions and differences

- No DOM binding, React hooks, browser event handlers, bundled logo, SVG geometry, web fonts or installer. The renderer supplies approved branding separately.
- The locale resolver handles the catalog's language and script distinctions, including Traditional Chinese. It does not embed the full international locale database.
- The portable client uses an adapter for navigation. A completed interaction triggers an authoritative read even without a session subscriber. A sign-in result alone cannot establish an authenticated session.
- The web flow uses an existing public client and a fixed HTTPS callback. Local plan access uses a separate consent flow. Both use RS256 identity tokens and same-origin HTTPS discovery endpoints.
- The file format is specific to this library. There is no import of devkit state or plaintext credential migration. No desktop shell, native keychain binding, application examples from the devkit or resource API client are included.

## Pre-publish checklist

- [ ] Recheck both commit pins, licenses and relevant notices against the release inputs.
- [ ] Verify that all 130 messages match the Apache-licensed source and review any new writing directions.
- [ ] Inspect package contents for third-party assets, devkit material, keys and credentials. Review separate permissions before incorporating any such material.
- [ ] Refresh the dependency inventory in NOTICE.md from all four restored projects and check package licenses and advisories.
- [ ] Build and test in Release, then inspect each NuGet archive for both framework assemblies, XML documentation, README, LICENSE and NOTICE.md.
- [ ] Validate provider registration, callback settings, consent, deployment key storage and any branding permissions for the target environment before distribution.
