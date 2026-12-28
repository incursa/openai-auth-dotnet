# Incursa.OpenAI.Auth notices

Copyright (c) Incursa. Licensed under the [Apache License, Version 2.0](LICENSE).

## OpenAI attribution

Incursa adapted the portable contracts, interaction and session behavior, button presentation, local font preferences and translated button copy from [openai/auth-javascript](https://github.com/openai/auth-javascript) at `39f0c91e9c3ffae71a64469fb1ce0d9542e6a837` on `main`, dated `2026-11-18T12:55:22-08:00`. OpenAI distributes that source under Apache-2.0. Incursa rewrote the implementation in C# and consolidated the two messages from each locale into a single JSON resource. The JavaScript runtime, React rendering code, CSS property list, bundler helpers and example applications referenced by the upstream third-party notices are absent from these packages.

[openai/sign-in-with-chatgpt-devkit](https://github.com/openai/sign-in-with-chatgpt-devkit) at `0a36fefeb913055c8c7a1a29b63d82b96b2e841a` on `main`, dated `2026-10-07T09:37:23-07:00`, is a separate behavioral reference. Copyright 2026 OpenAI. The **SIGN-IN WITH CHATGPT DEVKIT NONCOMMERCIAL LICENSE Version 1.0** grants no commercial-use rights. Commercial use of OpenAI's devkit contribution requires a separate written agreement with OpenAI. Incursa independently implemented the .NET protocol and storage layers. This distribution includes no devkit source, binaries, artwork, SVGs or font files. Its Apache license does not relicense the devkit or grant trademark rights.

OpenAI and ChatGPT are names of OpenAI. See the [upstream baseline](https://github.com/incursa/openai-auth-dotnet/blob/main/docs/upstream-baseline.md) for scope and release checks.

## NuGet dependencies

The table covers the resolved production, build and test dependencies for both target frameworks. Each package retains its own license. Package links identify the exact versions. The .NET and ASP.NET Core shared frameworks are supplied by the host.

| Package | Version | Reference | Authors | License |
| --- | --- | --- | --- | --- |
| [DiffEngine](https://www.nuget.org/packages/DiffEngine/11.3.0) | 11.3.0 | Transitive | [DiffEngine contributors](https://github.com/VerifyTests/DiffEngine/graphs/contributors) | MIT |
| [EmptyFiles](https://www.nuget.org/packages/EmptyFiles/4.4.0) | 4.4.0 | Transitive | [EmptyFiles contributors](https://github.com/SimonCropp/EmptyFiles/graphs/contributors) | MIT |
| [Microsoft.ApplicationInsights](https://www.nuget.org/packages/Microsoft.ApplicationInsights/2.23.0) | 2.23.0 | Transitive | Microsoft | MIT |
| [Microsoft.AspNetCore.TestHost](https://www.nuget.org/packages/Microsoft.AspNetCore.TestHost/10.0.0) | 10.0.0 | Direct | Microsoft | MIT |
| [Microsoft.Bcl.AsyncInterfaces](https://www.nuget.org/packages/Microsoft.Bcl.AsyncInterfaces/6.0.0) | 6.0.0 | Transitive | Microsoft | MIT |
| [Microsoft.Bcl.Cryptography](https://www.nuget.org/packages/Microsoft.Bcl.Cryptography/10.0.16) | 10.0.16 | Direct | Microsoft | MIT |
| [Microsoft.CodeCoverage](https://www.nuget.org/packages/Microsoft.CodeCoverage/18.3.0) | 18.3.0 | Transitive | Microsoft | MIT |
| [Microsoft.Extensions.DependencyInjection.Abstractions](https://www.nuget.org/packages/Microsoft.Extensions.DependencyInjection.Abstractions/8.0.0) | 8.0.0 | Transitive | Microsoft | MIT |
| [Microsoft.Extensions.Logging.Abstractions](https://www.nuget.org/packages/Microsoft.Extensions.Logging.Abstractions/8.0.0) | 8.0.0 | Transitive | Microsoft | MIT |
| [Microsoft.IdentityModel.Abstractions](https://www.nuget.org/packages/Microsoft.IdentityModel.Abstractions/8.19.2) | 8.19.2 | Transitive | Microsoft | MIT |
| [Microsoft.IdentityModel.JsonWebTokens](https://www.nuget.org/packages/Microsoft.IdentityModel.JsonWebTokens/8.19.2) | 8.19.2 | Direct | Microsoft | MIT |
| [Microsoft.IdentityModel.Logging](https://www.nuget.org/packages/Microsoft.IdentityModel.Logging/8.19.2) | 8.19.2 | Transitive | Microsoft | MIT |
| [Microsoft.IdentityModel.Tokens](https://www.nuget.org/packages/Microsoft.IdentityModel.Tokens/8.19.2) | 8.19.2 | Transitive | Microsoft | MIT |
| [Microsoft.NET.Test.Sdk](https://www.nuget.org/packages/Microsoft.NET.Test.Sdk/18.3.0) | 18.3.0 | Direct | Microsoft | MIT |
| [Microsoft.TestPlatform.ObjectModel](https://www.nuget.org/packages/Microsoft.TestPlatform.ObjectModel/18.3.0) | 18.3.0 | Transitive | Microsoft | MIT |
| [Microsoft.TestPlatform.TestHost](https://www.nuget.org/packages/Microsoft.TestPlatform.TestHost/18.3.0) | 18.3.0 | Transitive | Microsoft | MIT |
| [Microsoft.Testing.Extensions.Telemetry](https://www.nuget.org/packages/Microsoft.Testing.Extensions.Telemetry/1.9.1) | 1.9.1 | Transitive | Microsoft | MIT |
| [Microsoft.Testing.Extensions.TrxReport.Abstractions](https://www.nuget.org/packages/Microsoft.Testing.Extensions.TrxReport.Abstractions/1.9.1) | 1.9.1 | Transitive | Microsoft | MIT |
| [Microsoft.Testing.Platform.MSBuild](https://www.nuget.org/packages/Microsoft.Testing.Platform.MSBuild/1.9.1) | 1.9.1 | Transitive | Microsoft | MIT |
| [Microsoft.Testing.Platform](https://www.nuget.org/packages/Microsoft.Testing.Platform/1.9.1) | 1.9.1 | Transitive | Microsoft | MIT |
| [Microsoft.Win32.Registry](https://www.nuget.org/packages/Microsoft.Win32.Registry/5.0.0) | 5.0.0 | Transitive | Microsoft | MIT |
| [Newtonsoft.Json](https://www.nuget.org/packages/Newtonsoft.Json/13.0.3) | 13.0.3 | Transitive | James Newton-King | MIT |
| [Shouldly](https://www.nuget.org/packages/Shouldly/4.3.0) | 4.3.0 | Direct | Jake Ginnivan, Joseph Woodward, Simon Cropp | BSD-3-Clause |
| [StyleCop.Analyzers](https://www.nuget.org/packages/StyleCop.Analyzers/1.3.180) | 1.3.180 | Direct | Sam Harwell et. al. | MIT |
| [System.CodeDom](https://www.nuget.org/packages/System.CodeDom/6.0.0) | 6.0.0 | Transitive | Microsoft | MIT |
| [System.Formats.Asn1](https://www.nuget.org/packages/System.Formats.Asn1/10.0.16) | 10.0.16 | Transitive | Microsoft | MIT |
| [System.Management](https://www.nuget.org/packages/System.Management/6.0.1) | 6.0.1 | Transitive | Microsoft | MIT |
| [xunit.analyzers](https://www.nuget.org/packages/xunit.analyzers/1.27.0) | 1.27.0 | Transitive | jnewkirk,bradwilson,marcind | Apache-2.0 |
| [xunit.runner.visualstudio](https://www.nuget.org/packages/xunit.runner.visualstudio/3.1.5) | 3.1.5 | Direct | jnewkirk,bradwilson | Apache-2.0 |
| [xunit.v3.assert](https://www.nuget.org/packages/xunit.v3.assert/3.2.2) | 3.2.2 | Transitive | jnewkirk,bradwilson | Apache-2.0 |
| [xunit.v3.common](https://www.nuget.org/packages/xunit.v3.common/3.2.2) | 3.2.2 | Transitive | jnewkirk,bradwilson | Apache-2.0 |
| [xunit.v3.core.mtp-v1](https://www.nuget.org/packages/xunit.v3.core.mtp-v1/3.2.2) | 3.2.2 | Transitive | jnewkirk,bradwilson | Apache-2.0 |
| [xunit.v3.extensibility.core](https://www.nuget.org/packages/xunit.v3.extensibility.core/3.2.2) | 3.2.2 | Transitive | jnewkirk,bradwilson | Apache-2.0 |
| [xunit.v3.mtp-v1](https://www.nuget.org/packages/xunit.v3.mtp-v1/3.2.2) | 3.2.2 | Transitive | jnewkirk,bradwilson | Apache-2.0 |
| [xunit.v3.runner.common](https://www.nuget.org/packages/xunit.v3.runner.common/3.2.2) | 3.2.2 | Transitive | jnewkirk,bradwilson | Apache-2.0 |
| [xunit.v3.runner.inproc.console](https://www.nuget.org/packages/xunit.v3.runner.inproc.console/3.2.2) | 3.2.2 | Transitive | jnewkirk,bradwilson | Apache-2.0 |
| [xunit.v3](https://www.nuget.org/packages/xunit.v3/3.2.2) | 3.2.2 | Direct | jnewkirk,bradwilson | Apache-2.0 |
