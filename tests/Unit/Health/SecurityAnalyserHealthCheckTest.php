<?php

declare(strict_types=1);

use Capell\AIOrchestrator\Support\Ai\PrismProvider;
use Capell\AIOrchestrator\Support\AIOrchestratorModuleRegistry;
use Capell\Core\Contracts\Security\SecurityWeaknessAnalyser;
use Capell\Core\Support\Security\NullSecurityWeaknessAnalyser;
use Capell\SecurityAnalyser\Health\SecurityAnalyserHealthCheck;
use Capell\SecurityAnalyser\Support\AIOrchestratorSecurityWeaknessAnalyser;
use Capell\SecurityAnalyser\Support\SecurityAnalyserAIOrchestratorModule;

it('passes when the analyser is attached and the module is registered', function (): void {
    $this->app->bind(SecurityWeaknessAnalyser::class, AIOrchestratorSecurityWeaknessAnalyser::class);
    $registry = resolve(AIOrchestratorModuleRegistry::class);

    if (! isset($registry->modules()['security-analyser'])) {
        $registry->register(new SecurityAnalyserAIOrchestratorModule);
    }

    config()->set('prism.providers.openai.api_key', 'test-key');
    app()->instance(PrismProvider::class, new PrismProvider(['provider' => 'openai']));

    $results = SecurityAnalyserHealthCheck::runDiagnostics();

    expect(SecurityAnalyserHealthCheck::passed())->toBeTrue()
        ->and($results->pluck('passed')->unique()->all())->toBe([true]);
});

it('fails with a remediation when another analyser replaces it', function (): void {
    $this->app->bind(SecurityWeaknessAnalyser::class, NullSecurityWeaknessAnalyser::class);

    $result = (new SecurityAnalyserHealthCheck)->analyserBoundCheck();

    expect($result->passed)->toBeFalse()
        ->and($result->remediation)->not->toBeNull()
        ->and(SecurityAnalyserHealthCheck::passed())->toBeFalse();
});

it('says when no AI service is set up, unless the review is switched off', function (): void {
    config()->set('prism.providers.openai.api_key', '');
    app()->instance(PrismProvider::class, new PrismProvider(['provider' => 'openai']));

    $result = (new SecurityAnalyserHealthCheck)->serviceReadyCheck();

    expect($result->passed)->toBeFalse()
        ->and($result->remediation)->not->toBeNull();

    config()->set('capell-security-analyser.enabled', false);

    expect((new SecurityAnalyserHealthCheck)->serviceReadyCheck()->passed)->toBeTrue();
});
