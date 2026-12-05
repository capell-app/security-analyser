<?php

declare(strict_types=1);

use Capell\SecurityAnalyser\Actions\RunSecurityPostureReviewAction;
use Capell\SecurityAnalyser\Support\SecurityAnalyserAIOrchestratorModule;

it('declares its dependencies and sensitive, route-less security surface', function (): void {
    $path = dirname(__DIR__, 2);
    $manifest = json_decode((string) file_get_contents($path . '/capell.json'), true, flags: JSON_THROW_ON_ERROR);
    $composer = json_decode((string) file_get_contents($path . '/composer.json'), true, flags: JSON_THROW_ON_ERROR);

    expect(data_get($manifest, 'dependencies.requires'))->toContain('capell-app/core', 'capell-app/ai-orchestrator')
        ->and(data_get($composer, 'require'))->toHaveKeys(['capell-app/core', 'capell-app/ai-orchestrator'])
        ->and(data_get($manifest, 'capabilities'))->toBe([])
        ->and(data_get($manifest, 'security.riskTier'))->toBe('sensitive')
        ->and(data_get($manifest, 'security.externalHttpClients.clients'))->toBe([RunSecurityPostureReviewAction::class])
        ->and(data_get($manifest, 'security.externalHttpClients.requiresSecretRedaction'))->toBeTrue()
        ->and(data_get($manifest, 'security.publicSurface.routeNames'))->toBe([])
        ->and(data_get($manifest, 'security.adminSurface.authorization'))->toBe('permissions');
});

it('declares the permission its review ability checks so install can create it', function (): void {
    $manifest = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/capell.json'), true, flags: JSON_THROW_ON_ERROR);

    expect(data_get($manifest, 'permissions'))->toBe([SecurityAnalyserAIOrchestratorModule::REVIEW_POSTURE_PERMISSION]);
});

it('does not publish blanket filtering or no-write promises', function (string $relativePath): void {
    $copy = (string) file_get_contents(dirname(__DIR__, 2) . '/' . $relativePath);

    // These safety claims previously reached both the docs and the listing FAQ.
    // Filtering recognises patterns; the scan persists and updates findings.
    expect($copy)->not->toBeEmpty()
        ->not->toMatch('/anything that looks like a password or key is left out/i')
        ->not->toMatch('/never changes (?:anything|your site)/i')
        ->not->toMatch('/makes? no changes(?: to the site)?/i')
        ->not->toMatch('/never your configuration values/i');
})->with([
    'authored introduction' => ['docs/intro.md'],
    'claim evidence' => ['docs/intro.evidence.json'],
    'authored admin overview' => ['docs/overview.admin.md'],
    'generated README' => ['README.md'],
    'generated overview' => ['docs/overview.md'],
    'Marketplace description and FAQ' => ['capell.json'],
]);
