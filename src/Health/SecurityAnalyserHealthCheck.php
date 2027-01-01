<?php

declare(strict_types=1);

namespace Capell\SecurityAnalyser\Health;

use Capell\AIOrchestrator\Support\Ai\PrismProvider;
use Capell\AIOrchestrator\Support\AIOrchestratorModuleRegistry;
use Capell\Core\Contracts\Extensions\ChecksExtensionHealth;
use Capell\Core\Contracts\Security\SecurityWeaknessAnalyser;
use Capell\Core\Data\Diagnostics\DoctorCheckResultData;
use Capell\SecurityAnalyser\Support\AIOrchestratorSecurityWeaknessAnalyser;
use Illuminate\Support\Collection;
use Throwable;

final class SecurityAnalyserHealthCheck implements ChecksExtensionHealth
{
    public static function compatibleCapellApiVersion(): string
    {
        return '^1.0';
    }

    /**
     * @return Collection<int, DoctorCheckResultData>
     */
    public static function runDiagnostics(): Collection
    {
        $check = new self;

        return collect([
            $check->analyserBoundCheck(),
            $check->moduleRegisteredCheck(),
            $check->serviceReadyCheck(),
        ]);
    }

    public static function passed(): bool
    {
        return self::runDiagnostics()
            ->every(static fn (DoctorCheckResultData $result): bool => $result->passed);
    }

    public function analyserBoundCheck(): DoctorCheckResultData
    {
        $bound = $this->analyserIsBound();

        return new DoctorCheckResultData(
            label: (string) __('capell-security-analyser::health.analyser.label'),
            passed: $bound,
            message: $bound
                ? (string) __('capell-security-analyser::health.analyser.passed')
                : (string) __('capell-security-analyser::health.analyser.failed'),
            remediation: $bound
                ? null
                : (string) __('capell-security-analyser::health.analyser.remediation'),
            id: 'security-analyser.analyser.bound',
        );
    }

    public function moduleRegisteredCheck(): DoctorCheckResultData
    {
        $registered = $this->moduleIsRegistered();

        return new DoctorCheckResultData(
            label: (string) __('capell-security-analyser::health.module.label'),
            passed: $registered,
            message: $registered
                ? (string) __('capell-security-analyser::health.module.passed')
                : (string) __('capell-security-analyser::health.module.failed'),
            remediation: $registered
                ? null
                : (string) __('capell-security-analyser::health.module.remediation'),
            id: 'security-analyser.module.registered',
        );
    }

    /** Without a key nothing fails and nothing is ever reviewed, so say so here. */
    public function serviceReadyCheck(): DoctorCheckResultData
    {
        $ready = config('capell-security-analyser.enabled', true) !== true || $this->serviceHasCredentials();

        return new DoctorCheckResultData(
            label: (string) __('capell-security-analyser::health.service.label'),
            passed: $ready,
            message: $ready
                ? (string) __('capell-security-analyser::health.service.passed')
                : (string) __('capell-security-analyser::health.service.failed'),
            remediation: $ready
                ? null
                : (string) __('capell-security-analyser::health.service.remediation'),
            id: 'security-analyser.service.ready',
        );
    }

    private function serviceHasCredentials(): bool
    {
        try {
            return resolve(PrismProvider::class)->hasCredentials();
        } catch (Throwable) {
            return false;
        }
    }

    private function analyserIsBound(): bool
    {
        try {
            // The reviewer names itself, so a replacement bound later is detected without assuming its class.
            return resolve(SecurityWeaknessAnalyser::class)->name() === (new AIOrchestratorSecurityWeaknessAnalyser)->name();
        } catch (Throwable) {
            return false;
        }
    }

    private function moduleIsRegistered(): bool
    {
        try {
            return isset(resolve(AIOrchestratorModuleRegistry::class)->modules()['security-analyser']);
        } catch (Throwable) {
            return false;
        }
    }
}
