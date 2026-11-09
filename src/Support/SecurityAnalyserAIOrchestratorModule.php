<?php

declare(strict_types=1);

namespace Capell\SecurityAnalyser\Support;

use Capell\AIOrchestrator\Contracts\AIOrchestratorModule;
use Capell\AIOrchestrator\Data\AIOrchestratorCapabilityData;
use Capell\AIOrchestrator\Enums\AIOrchestratorApprovalLevel;
use Capell\SecurityAnalyser\Actions\RunSecurityPostureReviewAction;
use Override;

final class SecurityAnalyserAIOrchestratorModule implements AIOrchestratorModule
{
    #[Override]
    public function key(): string
    {
        return 'security-analyser';
    }

    #[Override]
    public function label(): string
    {
        return (string) __('capell-security-analyser::security-analyser.module');
    }

    #[Override]
    public function capabilities(): array
    {
        return [new AIOrchestratorCapabilityData(
            key: 'review-posture',
            label: (string) __('capell-security-analyser::security-analyser.capability'),
            description: (string) __('capell-security-analyser::security-analyser.description'),
            actionClass: RunSecurityPostureReviewAction::class,
            approvalLevel: AIOrchestratorApprovalLevel::None,
            requiredAbility: null,
        )];
    }
}
