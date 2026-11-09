# Security Analyser

<!-- prettier-ignore-start -->

## What it does

Security Analyser adds a forward-looking review step to Capell's security scan. When the scan runs (the scheduled scan, the Security page, or the scan command described in the README), the package sends a bounded summary of the installation's posture to the AI model configured in AI Orchestrator and turns the model's answer into advice-only findings. Core records them with the source **analyser** next to the built-in and advisory findings.

## What reaches the model

Only a structured inventory, never your configuration values:

- the list of registered weakness ids the model may use, and the installed Capell version;
- each installed package's name, version, trusted and enabled flags and auto-update policy;
- boolean posture flags only (for example whether debug mode or secure cookies are on); free-form values, anything whose name or value looks like a key, token, password, credential or connection string, and any value with embedded credentials are dropped before the prompt is built;
- advisory identifiers, affected and fixed versions.

The prompt is capped at a configurable byte budget (`prompt_byte_budget`, 48 KiB by default). Sections that do not fit are omitted rather than truncated mid-value.

## What it never does

- It never changes anything. Analyser findings are advice only: Core marks them as not remediable, and the approved-fix automation ignores them.
- It never invents weaknesses. A finding must name a weakness id that is registered in Core; anything else is dropped and counted in the log.
- It never logs prompts or model output. A failed or malformed review is logged with the exception class only, and the scan records the analyser as failed so earlier analyser findings stay open instead of being resolved against an empty answer.

## Turn it off or tune it

Set `capell-security-analyser.enabled` to `false` to keep the package installed but skip the review, or run the scan with `--no-analyser`. `max_findings`, `max_output_tokens`, `model` and `redaction_patterns` are documented in the package config file. The review runs through AI Orchestrator's module `security-analyser` and capability `review-posture`, so AI Orchestrator's provider settings, rate limits and policy guardrails apply.

---

For developers: see the [README](../README.md).

<!-- prettier-ignore-end -->
