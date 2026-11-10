<?php

declare(strict_types=1);

return [
    'analyser' => [
        'label' => 'Security Analyser: AI review attached to the security scan',
        'passed' => 'The Core security scan uses the Security Analyser for its advice-only AI review.',
        'failed' => 'The Core security scan is not using the Security Analyser, so no AI review is added to its report.',
        'remediation' => 'Ensure SecurityAnalyserServiceProvider is loaded and that nothing else binds the Core security weakness analyser after it.',
    ],
    'module' => [
        'label' => 'Security Analyser: AI Orchestrator module registered',
        'passed' => 'The Security Analyser is registered with AI Orchestrator, so its review can run.',
        'failed' => 'The Security Analyser is not registered with AI Orchestrator, so its review cannot run.',
        'remediation' => 'Install and enable AI Orchestrator, then reload the application so the module registers.',
    ],
];
