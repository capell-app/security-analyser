# Security Analyser

<!-- prettier-ignore-start -->

With the analyser on and an AI service ready, Capell can ask a model for a second opinion during a security scan. Its advice shows on the Security page, marked as coming from the analyser. You can read its severity and summary, with any evidence kept after safety checks, beside the built-in findings, which still run.

You choose the AI service in AI Orchestrator. OpenAI, Anthropic and Gemini need a key, saved in the AI settings or set on the server. Ollama needs none. The review joins the daily security scan, while Run scan now on the Security page runs the built-in checks. The review sends installed package details, plus known advisories and the names of the checks. It also sends a few on or off flags and short settings such as the site mode or cookie policy. It filters known password and key patterns from these details, but may miss a secret it does not recognise.

The prompt builder does not read your code or browse live pages. It does not read account records. Capell saves the advice it accepts and updates the findings as scans run. The analyser applies no fixes. If it flags nothing, that does not prove your site is safe.

## When the review runs

Security Analyser adds a review step to Capell's security scan when both Core's analyser setting and this package are enabled and the AI service is available. Core's scheduled scan runs daily by default; its schedule can be changed or disabled. A scan can also be started from the Security page or with the scan command described in the README. By default AI Orchestrator refuses AI calls from a web page (`require_queue_for_web`), so **Run scan now** runs the built-in checks and the review joins the daily scan and the command.

On the Security page, the user needs page access and management permission to start a scan. The analyser also checks its review ability, granted to global administrators or users with `ReviewPosture:SecurityAnalyser`. Console and scheduled reviews without a signed-in user run internally. AI Orchestrator's policy guardrails still apply.

## What reaches the model

The prompt builder reads the scan's structured inventory, not source files, live pages or account records. It includes the following details when they pass filtering and fit the byte budget:

- registered weakness ids and the installed Capell version;
- installed package names, versions, trusted and enabled flags, and auto-update policies;
- boolean posture facts with non-sensitive names, plus `app.key_present`, which reports whether the application key is set, not its value;
- short string values for `app.env`, `app.url_scheme`, `session.same_site`, `queue.default` and `cache.default`;
- advisory identifiers, package names, severity, affected versions and fixed versions.

Package and advisory text must pass character, length and credential-pattern checks. Boolean fact names and the selected string settings are also checked, with the explicit exception for `app.key_present`. Other free-form environment values are omitted. Mandatory patterns and any configured `redaction_patterns` filter recognised credential names, token formats and embedded credentials. This filtering cannot guarantee detection of every secret.

The prompt is capped at `prompt_byte_budget` (48 KiB by default, also the maximum). Entries or sections that do not fit are omitted rather than cut mid-value. The review calls AI Orchestrator once; its provider may use a cached response or retry an external request.

## What Capell saves

The package accepts findings only for registered weakness ids and validates their fields. Core records accepted findings with the source **analyser**, sanitises the output and updates finding statuses as scans run. Evidence may be filtered or replaced by a truncation marker when the sanitised map exceeds 8,192 bytes; the page does not promise every item the model returned.

The analyser applies no fixes or security-setting changes. Its findings are marked as not remediable, and Core's approved-fix automation excludes them. A scan can separately apply approved fixes for built-in findings. An empty analyser answer does not establish that the site is secure.

The analyser's own failure warning records the exception class rather than the prompt or response body. A failed or malformed review is reported to Core as a failure, so it does not resolve earlier findings against an empty answer. AI Orchestrator's logging, usage recording and cache are separate from this warning.

## Turn it off or tune it

Set `capell-security-analyser.enabled` to `false` to skip this package's review, disable `capell.security.analyser.enabled` in Core, or pass `--no-analyser` to the scan command. Core's `capell.security.scan.scheduled` and `capell.security.scan.at` control the scheduled scan. Built-in checks still run when a scan omits the analyser.

The package config also exposes `max_findings`, `max_output_tokens`, `model` and `redaction_patterns`. Reviews use AI Orchestrator's `security-analyser` module and `review-posture` capability, with its AI service settings, rate limits and policy guardrails.

---

For developers: see the [README](../README.md).

<!-- prettier-ignore-end -->
