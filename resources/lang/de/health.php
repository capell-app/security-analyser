<?php

declare(strict_types=1);

return [
    'analyser' => [
        'label' => 'Security Analyser: KI-Prüfung, die dem Sicherheitsscan zugeordnet ist',
        'passed' => 'Der Core-Sicherheitsscan verwendet den Security Analyser für seine rein beratende KI-Prüfung.',
        'failed' => 'Der Core-Sicherheitsscan verwendet den Security Analyser nicht, daher wird seinem Bericht keine KI-Prüfung hinzugefügt.',
        'remediation' => 'Stellen Sie sicher, dass SecurityAnalyserServiceProvider geladen wird und dass danach nichts anderes den Core-Analysator für Sicherheitsschwachstellen neu bindet.',
    ],
    'module' => [
        'label' => 'Security Analyser: AI-Orchestrator-Modul registriert',
        'passed' => 'Der Security Analyser ist bei AI Orchestrator registriert, daher kann seine Prüfung ausgeführt werden.',
        'failed' => 'Der Security Analyser ist nicht bei AI Orchestrator registriert, daher kann seine Prüfung nicht ausgeführt werden.',
        'remediation' => 'Installieren und aktivieren Sie AI Orchestrator und laden Sie anschließend die Anwendung neu, damit sich das Modul registriert.',
    ],
];
