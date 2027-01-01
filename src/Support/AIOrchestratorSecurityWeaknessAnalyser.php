<?php

declare(strict_types=1);

namespace Capell\SecurityAnalyser\Support;

use Capell\AIOrchestrator\Actions\RunAIOrchestratorCapabilityAction;
use Capell\AIOrchestrator\Data\AIOrchestratorRunData;
use Capell\AIOrchestrator\Support\Ai\PrismProvider;
use Capell\AIOrchestrator\Support\AIOrchestratorModuleRegistry;
use Capell\Core\Contracts\Security\SecurityWeaknessAnalyser;
use Capell\Core\Data\Security\SecurityInventoryPackageData;
use Capell\Core\Data\Security\SecurityPostureInventoryData;
use Capell\Core\Data\Security\SecurityWeaknessFindingData;
use Capell\Core\Enums\Security\SecurityFindingSource;
use Capell\Core\Enums\Security\SecurityWeaknessSeverity;
use Capell\Core\Facades\CapellCore;
use Capell\Core\Support\Security\SecurityWeaknessRegistry;
use Capell\SecurityAnalyser\Actions\BuildSecurityPosturePromptAction;
use Capell\SecurityAnalyser\Exceptions\SecurityAnalyserReviewFailedException;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Log;
use Override;
use Throwable;
use UnexpectedValueException;

final class AIOrchestratorSecurityWeaknessAnalyser implements SecurityWeaknessAnalyser
{
    #[Override]
    public function name(): string
    {
        return 'ai-orchestrator';
    }

    #[Override]
    public function isAvailable(): bool
    {
        try {
            if (! CapellCore::isPackageInstalled('capell-app/security-analyser') || config('capell-security-analyser.enabled', true) !== true || ! app()->bound(AIOrchestratorModuleRegistry::class) || ! isset(resolve(AIOrchestratorModuleRegistry::class)->modules()['security-analyser'])) {
                return false;
            }

            $user = auth()->user();

            // Somebody may manage the Security page without being allowed the review. Their scan goes without it.
            if ($user !== null && Gate::forUser($user)->denies(SecurityAnalyserAIOrchestratorModule::REVIEW_POSTURE_ABILITY)) {
                return false;
            }

            // Asks AI Orchestrator the same questions it asks before a call. Claiming to be ready when the call
            // would be refused fails the scan, and Core then closes none of the problems that have been put right.
            $provider = resolve(PrismProvider::class);

            return $provider->hasCredentials() && $provider->canCallInThisContext() && $provider->isAvailable();
        } catch (Throwable) {
            return false;
        }
    }

    #[Override]
    public function analyse(SecurityPostureInventoryData $inventory): array
    {
        try {
            $prompt = BuildSecurityPosturePromptAction::run($inventory);
            // A signed-in user starting the scan is authorised against the review ability;
            // only runs with no user (console, scheduler) are treated as internal.
            $actor = auth()->user();
            $items = RunAIOrchestratorCapabilityAction::run(new AIOrchestratorRunData('security-analyser', 'review-posture', $prompt, actor: $actor, internal: $actor === null));
            if (! is_array($items) || ! array_is_list($items)) {
                throw new UnexpectedValueException('Invalid security review result.');
            }

            $registry = resolve(SecurityWeaknessRegistry::class);
            $findings = [];
            $dropped = 0;
            $configuredMaximum = config('capell-security-analyser.max_findings', 25);
            $maximum = max(0, min(100, is_int($configuredMaximum) ? $configuredMaximum : 25));
            foreach ($items as $item) {
                if (! is_array($item) || ! is_string($item['weakness_id'] ?? null) || ! SecurityWeaknessRegistry::isValid($item['weakness_id']) || ! $registry->knows($item['weakness_id'])) {
                    $dropped++;

                    continue;
                }

                $severity = is_string($item['severity'] ?? null) ? SecurityWeaknessSeverity::tryFrom($item['severity']) : null;
                $composer = $item['composer_name'] ?? null;
                $confidence = $item['confidence'] ?? null;
                $evidence = $item['evidence'] ?? null;
                if ($severity === null || ! is_string($item['title'] ?? null) || trim($item['title']) === '' || ! is_string($item['summary'] ?? null) || trim($item['summary']) === '' || ($composer !== null && (! is_string($composer) || ! $inventory->package($composer) instanceof SecurityInventoryPackageData)) || (! is_int($confidence) && ! is_float($confidence)) || ! is_finite((float) $confidence) || ! is_array($evidence) || count($evidence) > 20) {
                    $dropped++;

                    continue;
                }

                $normalised = [];
                foreach ($evidence as $key => $value) {
                    // The facts sent to the model are yes or no and numbers, so its evidence often repeats them that way.
                    if (is_bool($value)) {
                        $value = $value ? 'true' : 'false';
                    } elseif (is_int($value) || is_float($value)) {
                        $value = (string) $value;
                    }

                    if (! is_string($key) || ! is_string($value) || strlen($key) > 100 || strlen($value) > 500) {
                        $dropped++;

                        continue 2;
                    }

                    $normalised[trim($key)] = trim($value);
                }

                ksort($normalised);
                $action = $item['recommended_action'] ?? null;
                if ($action !== null && ! is_string($action)) {
                    $dropped++;

                    continue;
                }

                if (count($findings) < $maximum) {
                    $findings[] = new SecurityWeaknessFindingData(
                        weaknessId: $item['weakness_id'],
                        fingerprint: SecurityWeaknessFindingData::fingerprintFor($item['weakness_id'], $composer ?? '', hash('sha256', json_encode($normalised, JSON_THROW_ON_ERROR))),
                        severity: $severity,
                        source: SecurityFindingSource::Analyser,
                        title: mb_substr($item['title'], 0, 200),
                        summary: mb_substr($item['summary'], 0, 2000),
                        evidence: $normalised,
                        composerName: $composer,
                        remediable: false,
                        recommendedAction: $action === null ? null : mb_substr($action, 0, 2000),
                        confidence: max(0.0, min(1.0, (float) $confidence)),
                    );
                }
            }

            if ($dropped > 0) {
                Log::warning('Security analyser dropped invalid findings.', ['count' => $dropped]);
            }

            // The model did report something. An empty result would tell Core that nothing was found.
            if ($findings === [] && $dropped > 0 && $maximum > 0) {
                throw new UnexpectedValueException('No finding in the security review could be used.');
            }

            return $findings;
        } catch (Throwable $throwable) {
            // Core treats an empty result as a successful review and resolves
            // earlier analyser findings, so a failed review must throw instead.
            Log::warning('Security analyser review failed.', ['exception' => $throwable::class]);

            throw SecurityAnalyserReviewFailedException::because($throwable);
        }
    }
}
