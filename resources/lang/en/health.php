<?php

declare(strict_types=1);

return [
    'analyser' => [
        'label' => 'Security Analyser: AI review attached to the security scan',
        'passed' => 'The Core security scan uses the Security Analyser for its advice-only AI review.',
        'failed' => 'The Core security scan is not using the Security Analyser, so no AI review is added to its report.',
        'remediation' => 'Ensure SecurityAnalyserServiceProvider is loaded and that nothing else binds the Core security weakness analyser after it.',
    ],
    'service' => [
        'label' => 'Security Analyser: AI service ready',
        'passed' => 'The AI service has what it needs, or the review is switched off.',
        'failed' => 'No AI service is set up, so scans run without the AI review.',
        'remediation' => 'Choose a service and save its key in the AI settings, or set enabled to false in config/capell-security-analyser.php.',
    ],
    'module' => [
        'label' => 'Security Analyser: AI Orchestrator module registered',
        'passed' => 'The Security Analyser is registered with AI Orchestrator.',
        'failed' => 'The Security Analyser is not registered with AI Orchestrator, so its review cannot run.',
        'remediation' => 'Install and enable AI Orchestrator, then reload the application so the module registers.',
    ],
];
