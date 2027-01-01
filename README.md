# Security Analyser

<!-- prettier-ignore-start -->

With the analyser on and an AI service ready, Capell can ask a model for a second opinion during a security scan. Its advice shows on the Security page, marked as coming from the analyser. You can read its severity and summary, with any evidence kept after safety checks, beside the built-in findings, which still run.

You choose the AI service in AI Orchestrator. OpenAI, Anthropic and Gemini need a key, saved in the AI settings or set on the server. Ollama needs none. The review joins the daily security scan, while Run scan now on the Security page runs the built-in checks. The review sends installed package details, plus known advisories and the names of the checks. It also sends a few on or off flags and short settings such as the site mode or cookie policy. It filters known password and key patterns from these details, but may miss a secret it does not recognise.

The prompt builder does not read your code or browse live pages. It does not read account records. Capell saves the advice it accepts and updates the findings as scans run. The analyser applies no fixes. If it flags nothing, that does not prove your site is safe.

- **Price and availability:** Check current availability and price on the [Capell Marketplace listing](https://capell.app/marketplace/extensions/security-analyser).
- **Licence:** Published under MIT in `composer.json`.
- **Requires:** `PHP ^8.3`, `capell-app/core ^1.0.100`, `capell-app/ai-orchestrator ^1.0.53`.
- **Install:** `composer require capell-app/security-analyser:@beta`.

## Quick Start

1. Install the package: `composer require capell-app/security-analyser:@beta`.
2. Verify the package provider and manifest contributions are registered in the host app.

## For Developers

The prompt builder and review run live in typed Actions behind Core's analyser contract, so the model provider and prompt can change without touching the scan.

## Configure

- **Configuration files:** `config/capell-security-analyser.php`.

## Limits And Pitfalls

- Install the required Capell packages at the versions in `composer.json`: `capell-app/core ^1.0.100`, `capell-app/ai-orchestrator ^1.0.53`.

## Screens And Workflow

![Close-up of the security findings](docs/screenshots/security-analyser-close-up.webp)

![Security page with analyser advice beside built-in findings](docs/screenshots/security-analyser-findings.png)

- Security page with analyser advice beside built-in findings (admin).
- Evidence for one analyser finding (admin).
- Close-up of the security findings (admin).

## Install Impact

- Required packages: `capell-app/core`, `capell-app/ai-orchestrator`.
- Admin navigation: no admin page or resource contribution is declared.
- Admin/editor extensions: none declared.
- Permissions: `ReviewPosture:SecurityAnalyser`.
- Public routes: none declared.
- Database changes: no package migrations declared.
- Config: `config/capell-security-analyser.php`.
- Settings: no package settings declared.
- Queues or schedules: none declared.
- Cache tags: none declared.
- Commands: none declared.

## Troubleshooting

| Symptom | Likely cause | Check | Fix |
| --- | --- | --- | --- |
| Package surface is missing after install | Provider or manifest is not loaded | Confirm `capell.json`, package `composer.json`, and provider registration | Reinstall the package, refresh Composer autoload, and clear host caches |

## Upgrading

No manual steps between minor versions.

Read [CHANGELOG.md](CHANGELOG.md) before upgrading.

## Next Steps

- [Package docs](docs/README.md)
- [Overview](docs/overview.md)
- Configuration files: [`config/capell-security-analyser.php`](config/capell-security-analyser.php).
- [Troubleshooting](#troubleshooting)
- [Developer reference](docs/reference.md)
- [Capell content language plan](../../docs/CONTENT_LANGUAGE_PLAN.md)
- [Capell documentation design system](../../docs/DESIGN_SYSTEM.md)
- [Capell and package ERD notes](../../docs/erd/capell-and-package-erds.md)
- Related packages: [AI Orchestrator](../ai-orchestrator/README.md).

<!-- prettier-ignore-end -->
