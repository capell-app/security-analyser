<?php

declare(strict_types=1);

return [
    'enabled' => true,
    'max_findings' => 25,
    'prompt_byte_budget' => 49152,
    'max_output_tokens' => 2048,
    'model' => null,
    'redaction_patterns' => [
        '/key|token|secret|password|credential|dsn/i',
        '/(?:[a-z][a-z0-9+.-]*:\/\/[^\s\/@]+:[^\s\/@]+@)/i',
        '/(?:bearer\s+|sk-|ghp_|github_pat_)/i',
    ],
];
