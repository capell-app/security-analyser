<?php

declare(strict_types=1);

it('declares its dependencies and sensitive, route-less security surface', function (): void {
    $path = dirname(__DIR__, 2);
    $manifest = json_decode((string) file_get_contents($path . '/capell.json'), true, flags: JSON_THROW_ON_ERROR);
    $composer = json_decode((string) file_get_contents($path . '/composer.json'), true, flags: JSON_THROW_ON_ERROR);

    expect(data_get($manifest, 'dependencies.requires'))->toContain('capell-app/core', 'capell-app/ai-orchestrator')
        ->and(data_get($composer, 'require'))->toHaveKeys(['capell-app/core', 'capell-app/ai-orchestrator'])
        ->and(data_get($manifest, 'capabilities'))->toContain('security-analyser')
        ->and(data_get($manifest, 'security.riskTier'))->toBe('sensitive')
        ->and(data_get($manifest, 'security.externalHttpClients.clients'))->toBe(['Capell\\SecurityAnalyser\\Actions\\RunSecurityPostureReviewAction'])
        ->and(data_get($manifest, 'security.externalHttpClients.requiresSecretRedaction'))->toBeTrue()
        ->and(data_get($manifest, 'security.publicSurface.routeNames'))->toBe([])
        ->and(data_get($manifest, 'security.adminSurface.authorization'))->toBe('none');
});
