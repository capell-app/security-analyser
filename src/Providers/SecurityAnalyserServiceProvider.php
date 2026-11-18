<?php

declare(strict_types=1);

namespace Capell\SecurityAnalyser\Providers;

use Capell\AIOrchestrator\Support\AIOrchestratorModuleRegistry;
use Capell\Core\Contracts\Security\SecurityWeaknessAnalyser;
use Capell\Core\Facades\CapellCore;
use Capell\Core\Support\Packages\AbstractPackageServiceProvider;
use Capell\SecurityAnalyser\Support\AIOrchestratorSecurityWeaknessAnalyser;
use Capell\SecurityAnalyser\Support\SecurityAnalyserAIOrchestratorModule;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Gate;
use Override;
use Spatie\LaravelPackageTools\Package;
use Throwable;

final class SecurityAnalyserServiceProvider extends AbstractPackageServiceProvider
{
    public static string $name = 'capell-security-analyser';

    public static string $packageName = 'capell-app/security-analyser';

    #[Override]
    public function configurePackage(Package $package): void
    {
        $package->name(self::$name)->hasConfigFile()->hasTranslations();
    }

    #[Override]
    protected function bootInstalledRuntime(): void
    {
        // Core uses bindIf: this explicit bind replaces its default in either provider order.
        $this->app->bind(SecurityWeaknessAnalyser::class, AIOrchestratorSecurityWeaknessAnalyser::class);

        $this->registerReviewPostureAbility();

        if (class_exists(AIOrchestratorModuleRegistry::class) && CapellCore::isPackageAvailable('capell-app/ai-orchestrator')) {
            $this->callAfterResolving(AIOrchestratorModuleRegistry::class, static function (AIOrchestratorModuleRegistry $registry): void {
                if (! isset($registry->modules()['security-analyser'])) {
                    $registry->register(new SecurityAnalyserAIOrchestratorModule);
                }
            });
        }
    }

    private function registerReviewPostureAbility(): void
    {
        Gate::define(SecurityAnalyserAIOrchestratorModule::REVIEW_POSTURE_ABILITY, static function (mixed $user): bool {
            if (! $user instanceof Authenticatable) {
                return false;
            }

            if (method_exists($user, 'isGlobalAdmin') && $user->isGlobalAdmin() === true) {
                return true;
            }

            if (! method_exists($user, 'hasPermissionTo')) {
                return false;
            }

            try {
                return $user->hasPermissionTo(SecurityAnalyserAIOrchestratorModule::REVIEW_POSTURE_PERMISSION) === true;
            } catch (Throwable) {
                // An unregistered permission is a denial, never an error.
                return false;
            }
        });
    }
}
