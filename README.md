# Security Analyser

<!-- prettier-ignore-start -->

## What It Does

Security Analyser adds an advice-only AI review step to the Core security scan, turning a bounded posture inventory into findings recorded next to the built-in checks.

- **Price and availability:** Check current availability and price on the [Capell Marketplace listing](https://capell.app/extensions/security-analyser).
- **Licence:** Published under MIT in `composer.json`.
- **Requires:** `PHP ^8.3`, `capell-app/core ^1.0.76`, `capell-app/ai-orchestrator ^1.0.1`.
- **Install:** `composer require capell-app/security-analyser`.

Operators see analyser findings on the Security page and in the scan output with the source marked as analyser. Findings never apply changes on their own.

## Who It Is For

**For developers:** The prompt builder and review run live in typed Actions behind Core's analyser contract, so the model provider and prompt can change without touching the scan.

**For teams:** Teams get forward-looking security advice from each scan without sending configuration values to the model.

## Quick Start

1. Install the package: `composer require capell-app/security-analyser`.
2. Verify the package provider and manifest contributions are registered in the host app.

## Configure

- **Configuration files:** `config/capell-security-analyser.php`.

## Limits And Pitfalls

- Install the required Capell packages at the versions in `composer.json`: `capell-app/core ^1.0.76`, `capell-app/ai-orchestrator ^1.0.1`.

## Screens And Workflow

Docs gap: add `docs/screenshots.json` before promoting this package with visual workflow claims.

- Admin index screen if the package has a Filament resource.
- Create/edit screen if editors create records.
- Settings/configuration screen when settings exist.
- Frontend output when the package renders public pages.
- Package detail or install intent screen when marketplace-owned.

## Install Impact

- Required packages: `capell-app/core`, `capell-app/ai-orchestrator`.
- Admin navigation: no admin page or resource contribution is declared.
- Admin/editor extensions: none declared.
- Permissions: no package permission declarations or Shield gates detected; host access rules still apply.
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
