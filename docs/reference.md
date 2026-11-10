# Security Analyser reference

<!-- prettier-ignore-start -->

Developer reference for `capell-app/security-analyser`. Start with the [README](../README.md) for what the extension does and how to install it.

## Package Details

Security Analyser is an **Available**, **No schema impact** Capell package in the **Capell Essentials** product group. It ships as `capell-app/security-analyser` and extends these surfaces: none declared.

- Status: Available
- Tier: free
- Bundle: foundation
- Composer package: `capell-app/security-analyser`
- Namespace: `Capell\SecurityAnalyser`
- Theme key: not applicable

## Technical Shape

### Service providers

- `Capell\SecurityAnalyser\Providers\SecurityAnalyserServiceProvider`

### Config files

- `packages/security-analyser/config/capell-security-analyser.php`

### Actions

- `BuildSecurityPosturePromptAction`
- `RunSecurityPostureReviewAction`

### Health checks

- `Capell\SecurityAnalyser\Health\SecurityAnalyserHealthCheck`


## Data Model

This package has no schema impact. It registers runtime behaviour through `Capell\SecurityAnalyser\Providers\SecurityAnalyserServiceProvider` while persistence remains with Capell core or required packages.

<!-- prettier-ignore-end -->
