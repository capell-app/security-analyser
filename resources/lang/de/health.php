<?php

declare(strict_types=1);

return [
    'analyser' => [
        'label' => 'Security Analyser: KI-Prüfung, die dem Sicherheitsscan zugeordnet ist',
        'passed' => 'Der Core-Sicherheitsscan verwendet den Security Analyser für seine rein beratende KI-Prüfung.',
        'failed' => 'Der Core-Sicherheitsscan verwendet den Security Analyser nicht, daher wird seinem Bericht keine KI-Prüfung hinzugefügt.',
        'remediation' => 'Stellen Sie sicher, dass SecurityAnalyserServiceProvider geladen wird und dass danach nichts anderes den Core-Analysator für Sicherheitsschwachstellen neu bindet.',
    ],
    'service' => [
        'label' => 'Security Analyser: KI-Dienst bereit',
        'passed' => 'Der KI-Dienst hat alles, was er braucht, oder die Prüfung ist ausgeschaltet.',
        'failed' => 'Es ist kein KI-Dienst eingerichtet, daher laufen Scans ohne die KI-Prüfung.',
        'remediation' => 'Wählen Sie in den KI-Einstellungen einen Dienst und speichern Sie seinen Schlüssel, oder setzen Sie enabled in config/capell-security-analyser.php auf false.',
    ],
    'module' => [
        'label' => 'Security Analyser: AI-Orchestrator-Modul registriert',
        'passed' => 'Der Security Analyser ist bei AI Orchestrator registriert.',
        'failed' => 'Der Security Analyser ist nicht bei AI Orchestrator registriert, daher kann seine Prüfung nicht ausgeführt werden.',
        'remediation' => 'Installieren und aktivieren Sie AI Orchestrator und laden Sie anschließend die Anwendung neu, damit sich das Modul registriert.',
    ],
];
