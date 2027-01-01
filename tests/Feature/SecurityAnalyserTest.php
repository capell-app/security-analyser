<?php

declare(strict_types=1);

use Capell\AIOrchestrator\Actions\RunAIOrchestratorCapabilityAction;
use Capell\AIOrchestrator\Data\AIOrchestratorRunData;
use Capell\AIOrchestrator\Data\AIOrchestratorRuntimeSettingsData;
use Capell\AIOrchestrator\Support\Ai\AiResponse;
use Capell\AIOrchestrator\Support\Ai\PrismProvider;
use Capell\AIOrchestrator\Support\AIOrchestratorModuleRegistry;
use Capell\AIOrchestrator\Support\AIOrchestratorPolicyGuardrailRegistry;
use Capell\Core\Actions\Security\RunSecurityWeaknessScanAction;
use Capell\Core\Contracts\Security\SecurityWeaknessAnalyser;
use Capell\Core\Contracts\Security\SecurityWeaknessCheck;
use Capell\Core\Data\Security\SecurityInventoryPackageData;
use Capell\Core\Data\Security\SecurityPostureInventoryData;
use Capell\Core\Facades\CapellCore;
use Capell\Core\Support\Security\SecurityWeaknessRegistry;
use Capell\SecurityAnalyser\Actions\BuildSecurityPosturePromptAction;
use Capell\SecurityAnalyser\Actions\RunSecurityPostureReviewAction;
use Capell\SecurityAnalyser\Exceptions\SecurityAnalyserReviewFailedException;
use Capell\SecurityAnalyser\Providers\SecurityAnalyserServiceProvider;
use Capell\SecurityAnalyser\Support\AIOrchestratorSecurityWeaknessAnalyser;
use Capell\SecurityAnalyser\Support\SecurityAnalyserAIOrchestratorModule;
use Carbon\CarbonImmutable;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Access\Authorizable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Log;

function securityInventory(): SecurityPostureInventoryData
{
    return new SecurityPostureInventoryData('1.0.0', [new SecurityInventoryPackageData('vendor/example', '1.2.3', trusted: true, enabled: true)], [
        'app.debug' => true,
        'secret_key' => true,
        'database_url' => 'postgres://user:password@example.test/db',
        'innocent' => 'sk-secret-value',
    ], [], CarbonImmutable::parse('2026-01-01'));
}

function securityReviewProvider(string $content, bool $throws = false): PrismProvider
{
    return new class($content, $throws) extends PrismProvider
    {
        public function __construct(private readonly string $content, private readonly bool $throws)
        {
            parent::__construct([]);
        }

        #[Override]
        public function chat(array $params): AiResponse
        {
            if ($this->throws) {
                throw new RuntimeException('secret provider response');
            }

            return new AiResponse($this->content, 1, 'fake', 0.0);
        }
    };
}

beforeEach(function (): void {
    $registry = new SecurityWeaknessRegistry;
    $registry->registerCheck(new class implements SecurityWeaknessCheck
    {
        #[Override]
        public function weaknessId(): string
        {
            return 'app.debug_enabled';
        }

        #[Override]
        public function detect(SecurityPostureInventoryData $inventory): array
        {
            return [];
        }
    });
    app()->instance(SecurityWeaknessRegistry::class, $registry);
    $modules = new AIOrchestratorModuleRegistry;
    $modules->register(new SecurityAnalyserAIOrchestratorModule);

    app()->instance(AIOrchestratorModuleRegistry::class, $modules);
    app()->instance(AIOrchestratorPolicyGuardrailRegistry::class, new AIOrchestratorPolicyGuardrailRegistry);

    config()->set('capell-security-analyser', require __DIR__ . '/../../config/capell-security-analyser.php');
});

it('builds a bounded inventory prompt without secret-like environment data', function (): void {
    config()->set('capell-security-analyser.prompt_byte_budget', 300);
    $prompt = BuildSecurityPosturePromptAction::run(securityInventory());
    expect(strlen($prompt))->toBeLessThanOrEqual(300)
        ->and($prompt)->toContain('vendor/example')
        ->and($prompt)->not->toContain('secret_key')->not->toContain('database_url')->not->toContain('password')->not->toContain('sk-secret-value');
});

it('forwards core posture facts the review needs while still dropping secret-like ones', function (): void {
    $inventory = new SecurityPostureInventoryData('1.0.0', [], [
        'app.key_present' => true,
        'app.env' => 'production',
        'app.url_scheme' => 'https',
        'session.same_site' => 'lax',
        'queue.default' => 'redis',
        'app.debug' => false,
        'other.api_key' => true,
        'app.name' => 'My private site name',
        'cache.default' => 'sk-secret-value',
    ], [], CarbonImmutable::parse('2026-01-01'));

    $environment = data_get(json_decode(BuildSecurityPosturePromptAction::run($inventory), true, flags: JSON_THROW_ON_ERROR), 'environment');

    expect($environment)->toBe([
        'app.key_present' => true,
        'app.env' => 'production',
        'app.url_scheme' => 'https',
        'session.same_site' => 'lax',
        'queue.default' => 'redis',
        'app.debug' => false,
    ]);
});

it('binds the analyser when the installed package runtime is activated', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->register(SecurityAnalyserServiceProvider::class);
    expect(resolve(SecurityWeaknessAnalyser::class)::class)->toBe(AIOrchestratorSecurityWeaknessAnalyser::class);
    config()->set('capell-security-analyser.enabled', false);
    expect(resolve(SecurityWeaknessAnalyser::class)->isAvailable())->toBeFalse();
});

it('fails closed when the module is absent', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->instance(AIOrchestratorModuleRegistry::class, new AIOrchestratorModuleRegistry);
    expect((new AIOrchestratorSecurityWeaknessAnalyser)->isAvailable())->toBeFalse();
});

it('parses registered findings and keeps fingerprints stable', function (): void {
    $item = ['weakness_id' => 'app.debug_enabled', 'severity' => 'high', 'title' => 'Debug', 'summary' => 'Debug is enabled', 'composer_name' => 'vendor/example', 'confidence' => 1.5, 'evidence' => ['state' => 'enabled']];
    $unknown = array_replace($item, ['weakness_id' => 'unknown.weakness']);
    app()->instance(PrismProvider::class, securityReviewProvider(json_encode(['findings' => [$unknown, $item, $item]], JSON_THROW_ON_ERROR)));
    config()->set('capell-security-analyser.max_findings', 1);
    $log = Log::spy();
    $analyser = new AIOrchestratorSecurityWeaknessAnalyser;
    $first = $analyser->analyse(securityInventory());
    $second = $analyser->analyse(securityInventory());
    expect($first)->toHaveCount(1)
        ->and($first[0]->confidence)->toBe(1.0)
        ->and($first[0]->remediable)->toBeFalse()
        ->and($first[0]->composerName)->toBe('vendor/example')
        ->and($first[0]->fingerprint)->toBe($second[0]->fingerprint);
    $log->shouldHaveReceived('warning')->with('Security analyser dropped invalid findings.', ['count' => 1])->twice();
});

it('keeps a finding whose evidence repeats a yes or no fact, also from an answer in a code fence', function (): void {
    $answer = json_encode(['findings' => [
        ['weakness_id' => 'app.debug_enabled', 'severity' => 'high', 'title' => 'Debug', 'summary' => 'Debug is enabled', 'confidence' => 0.9, 'evidence' => ['app.debug' => true]],
    ]], JSON_THROW_ON_ERROR);
    app()->instance(PrismProvider::class, securityReviewProvider("```json\n" . $answer . "\n```"));

    $findings = (new AIOrchestratorSecurityWeaknessAnalyser)->analyse(securityInventory());

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->evidence)->toBe(['app.debug' => 'true']);
});

it('reports a failed review when no finding in the answer can be used, never a clean one', function (): void {
    app()->instance(PrismProvider::class, securityReviewProvider(json_encode(['findings' => [
        ['weakness_id' => 'app.debug_enabled', 'severity' => 'serious', 'title' => 'Debug', 'summary' => 'Debug is enabled', 'confidence' => 0.9, 'evidence' => []],
    ]], JSON_THROW_ON_ERROR)));

    expect(fn (): array => (new AIOrchestratorSecurityWeaknessAnalyser)->analyse(securityInventory()))
        ->toThrow(SecurityAnalyserReviewFailedException::class);
});

it('throws a body-free exception on malformed output or provider failure so Core keeps earlier findings open', function (bool $throws): void {
    app()->instance(PrismProvider::class, securityReviewProvider('private response body', $throws));
    $log = Log::spy();
    $thrown = null;
    try {
        (new AIOrchestratorSecurityWeaknessAnalyser)->analyse(securityInventory());
    } catch (SecurityAnalyserReviewFailedException $securityAnalyserReviewFailedException) {
        $thrown = $securityAnalyserReviewFailedException;
    }

    expect($thrown)->toBeInstanceOf(SecurityAnalyserReviewFailedException::class);
    assert($thrown instanceof SecurityAnalyserReviewFailedException);
    expect($thrown->getMessage())->not->toContain('private')->not->toContain('secret')
        ->and($thrown->getPrevious())->not->toBeNull();
    $log->shouldHaveReceived('warning')->once()->withArgs(fn (string $message, array $context): bool => $message === 'Security analyser review failed.' && array_keys($context) === ['exception'] && ! str_contains(json_encode($context, JSON_THROW_ON_ERROR), 'private'));
})->with([false, true]);

it('is recorded as a failed analyser by the Core scan without resolving earlier analyser findings', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->register(SecurityAnalyserServiceProvider::class);
    app()->instance(AIOrchestratorRuntimeSettingsData::class, new AIOrchestratorRuntimeSettingsData(['provider' => 'openai'], [], []));

    config()->set('prism.providers.openai.api_key', 'test-key');
    app()->instance(PrismProvider::class, securityReviewProvider('not json', false));
    $log = Log::spy();

    $result = RunSecurityWeaknessScanAction::run();

    expect($result->analyserUsed)->toBe('ai-orchestrator')
        ->and($result->failures)->toContain('analyser: ' . AIOrchestratorSecurityWeaknessAnalyser::class)
        ->and($result->resolvedFindings)->toBe(0);
});

it('requires a configured provider key and an available provider', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->instance(AIOrchestratorRuntimeSettingsData::class, new AIOrchestratorRuntimeSettingsData(['provider' => 'openai'], [], []));
    app()->instance(PrismProvider::class, securityReviewProvider('{"findings":[]}'));

    $analyser = new AIOrchestratorSecurityWeaknessAnalyser;
    config()->set('prism.providers.openai.api_key', '');
    expect($analyser->isAvailable())->toBeFalse();
    config()->set('prism.providers.openai.api_key', 'test-key');
    expect($analyser->isAvailable())->toBeTrue();
});

it('is ready with a key typed into AI settings and none on the server', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    config()->set('prism.providers.openai.api_key', '');
    app()->instance(PrismProvider::class, new PrismProvider(['provider' => 'openai', 'api_key' => 'saved-in-settings']));

    expect((new AIOrchestratorSecurityWeaknessAnalyser)->isAvailable())->toBeTrue();
});

it('leaves the review out of a scan where AI calls must wait for a queue worker, so the scan does not fail', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->register(SecurityAnalyserServiceProvider::class);
    config()->set('prism.providers.openai.api_key', 'test-key');
    app()->instance(PrismProvider::class, new class([]) extends PrismProvider
    {
        #[Override]
        public function canCallInThisContext(): bool
        {
            return false;
        }

        #[Override]
        public function chat(array $params): AiResponse
        {
            throw new LogicException('AI provider calls must be executed by a queued worker.');
        }
    });

    $result = RunSecurityWeaknessScanAction::run();

    expect($result->analyserUsed)->toBeNull()
        ->and($result->failures)->not->toContain('analyser: ' . AIOrchestratorSecurityWeaknessAnalyser::class);
});

it('is offered to a signed-in person only with the ability to run the review', function (bool $permitted): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->register(SecurityAnalyserServiceProvider::class);
    config()->set('prism.providers.openai.api_key', 'test-key');
    app()->instance(PrismProvider::class, new PrismProvider(['provider' => 'openai']));
    auth()->setUser(securityReviewActor($permitted));

    expect((new AIOrchestratorSecurityWeaknessAnalyser)->isAvailable())->toBe($permitted);
})->with(['with it' => true, 'without it' => false]);

function securityReviewActor(bool $permitted): Authenticatable
{
    return new readonly class($permitted) implements Authenticatable, Authorizable
    {
        public function __construct(private bool $permitted) {}

        /**
         * @param  iterable<string>|string  $abilities
         * @param  array<mixed>|mixed  $arguments
         */
        public function can($abilities, $arguments = []): bool
        {
            return false;
        }

        public function hasRole(string $role): bool
        {
            return false;
        }

        public function hasPermissionTo(string $permission): bool
        {
            return $this->permitted && $permission === SecurityAnalyserAIOrchestratorModule::REVIEW_POSTURE_PERMISSION;
        }

        public function checkPermissionTo(string $permission): bool
        {
            return $this->hasPermissionTo($permission);
        }

        public function getAuthIdentifierName(): string
        {
            return 'id';
        }

        public function getAuthIdentifier(): int
        {
            return 1;
        }

        public function getAuthPasswordName(): string
        {
            return 'password';
        }

        public function getAuthPassword(): string
        {
            return '';
        }

        public function getRememberToken(): ?string
        {
            return null;
        }

        public function setRememberToken($value): void {}

        public function getRememberTokenName(): string
        {
            return 'remember_token';
        }
    };
}

it('denies review-posture to a user without the ability and allows one with it', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->register(SecurityAnalyserServiceProvider::class);
    app()->instance(PrismProvider::class, securityReviewProvider(json_encode(['findings' => []], JSON_THROW_ON_ERROR)));

    $prompt = BuildSecurityPosturePromptAction::run(securityInventory());

    expect(fn (): mixed => RunAIOrchestratorCapabilityAction::run(new AIOrchestratorRunData('security-analyser', 'review-posture', $prompt, actor: securityReviewActor(false))))
        ->toThrow(AuthorizationException::class)
        ->and(fn (): mixed => RunAIOrchestratorCapabilityAction::run(new AIOrchestratorRunData('security-analyser', 'review-posture', $prompt)))
        ->toThrow(AuthorizationException::class)
        ->and(Gate::forUser(securityReviewActor(true))->allows(SecurityAnalyserAIOrchestratorModule::REVIEW_POSTURE_ABILITY))->toBeTrue()
        ->and(RunAIOrchestratorCapabilityAction::run(new AIOrchestratorRunData('security-analyser', 'review-posture', $prompt, actor: securityReviewActor(true))))->toBe([]);
});

it('still runs the analyser internally without an acting user', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->register(SecurityAnalyserServiceProvider::class);
    app()->instance(PrismProvider::class, securityReviewProvider(json_encode(['findings' => []], JSON_THROW_ON_ERROR)));

    expect((new AIOrchestratorSecurityWeaknessAnalyser)->analyse(securityInventory()))->toBe([]);
});

it('refuses the review for a signed-in user without the ability and runs it with the ability', function (): void {
    CapellCore::registerPackage('capell-app/security-analyser', path: (string) realpath(__DIR__ . '/../..'));
    CapellCore::forcePackageInstalled('capell-app/security-analyser');
    app()->register(SecurityAnalyserServiceProvider::class);
    app()->instance(PrismProvider::class, securityReviewProvider(json_encode(['findings' => []], JSON_THROW_ON_ERROR)));

    $analyser = new AIOrchestratorSecurityWeaknessAnalyser;

    auth()->setUser(securityReviewActor(false));
    expect(fn (): array => $analyser->analyse(securityInventory()))->toThrow(SecurityAnalyserReviewFailedException::class);

    auth()->setUser(securityReviewActor(true));
    expect($analyser->analyse(securityInventory()))->toBe([]);
});

it('asks for a new review each time a person asks, and lets a scheduled one use a recent answer', function (): void {
    /** @var ArrayObject<int, mixed> $askIds */
    $askIds = new ArrayObject;
    app()->instance(PrismProvider::class, new class($askIds) extends PrismProvider
    {
        /** @param  ArrayObject<int, mixed>  $askIds */
        public function __construct(private readonly ArrayObject $askIds)
        {
            parent::__construct([]);
        }

        #[Override]
        public function chat(array $params): AiResponse
        {
            $this->askIds->append($params['ask_id'] ?? null);

            return new AiResponse('{"findings":[]}', 1, 'fake', 0.0);
        }
    });

    foreach ([securityReviewActor(true), securityReviewActor(true), null] as $actor) {
        RunSecurityPostureReviewAction::run(new AIOrchestratorRunData('security-analyser', 'review-posture', 'Inventory', actor: $actor));
    }

    expect($askIds[0])->toBeString()->not->toBe($askIds[1])
        ->and($askIds[2])->toBeNull();
});
