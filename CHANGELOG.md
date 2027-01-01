# Changelog

## Unreleased

- Needs AI Orchestrator 1.0.53 or newer.
- An answer of the AI service that cannot be used counts as a failed review. Before, the scan could say that nothing was found.
- A finding is kept when the service wraps its answer in a code block or states a fact as yes, no or a number.
- A key saved in the AI settings is enough. Before, the review ran only with a key on the server.
- The review is left out of a scan where it could not run, such as **Run scan now** while AI calls wait for a queue worker, so the scan no longer ends as failed.
- The health check says when no AI service is set up, as scans then run without the review.

## 1.0.0

- Add advice-only AI Orchestrator review to Core security scans.
