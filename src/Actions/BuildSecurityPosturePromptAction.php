<?php

declare(strict_types=1);

namespace Capell\SecurityAnalyser\Actions;

use Capell\Core\Data\Security\SecurityPostureInventoryData;
use Capell\Core\Support\Security\SecurityWeaknessRegistry;
use Lorisleiva\Actions\Concerns\AsFake;
use Lorisleiva\Actions\Concerns\AsObject;

final class BuildSecurityPosturePromptAction
{
    use AsFake;
    use AsObject;

    /** Core facts that only say whether something is set, never what it is. */
    private const array PRESENCE_FACTS = ['app.key_present'];

    /** Core facts whose values are short names of a setting, such as an environment or driver. */
    private const array SETTING_FACTS = ['app.env', 'app.url_scheme', 'session.same_site', 'queue.default', 'cache.default'];

    public function handle(SecurityPostureInventoryData $inventory): string
    {
        $configuredBudget = config('capell-security-analyser.prompt_byte_budget', 49152);
        $budget = max(2, min(49152, is_int($configuredBudget) ? $configuredBudget : 49152));
        $data = [];
        // Add the most valuable facts first; sections and later entries that do not fit are omitted.
        $registry = resolve(SecurityWeaknessRegistry::class);
        $ids = array_unique([...array_keys($registry->checks()), ...array_keys($registry->remediations())]);
        sort($ids);
        $this->add($data, 'registered_weakness_ids', [], $budget);
        foreach ($ids as $id) {
            $this->append($data, 'registered_weakness_ids', $id, $budget);
        }

        $version = $this->safeAtom($inventory->capellVersion);
        if ($version !== null) {
            $this->add($data, 'capell_version', $version, $budget);
        }

        $this->add($data, 'installed_packages', [], $budget);
        foreach ($inventory->installedPackages as $package) {
            $name = $this->safeAtom($package->composerName);
            if ($name === null) {
                continue;
            }

            $this->append($data, 'installed_packages', [
                'name' => $name,
                'version' => $this->safeAtom($package->version),
                'trusted' => $package->trusted,
                'enabled' => $package->enabled,
                'auto_update_policy' => $this->safeAtom($package->autoUpdatePolicy),
            ], $budget);
        }

        $this->add($data, 'environment', [], $budget);
        foreach ($inventory->environment as $key => $value) {
            if (! $this->forwardableFact($key, $value)) {
                continue;
            }

            $candidate = $data;
            $environment = is_array($candidate['environment'] ?? null) ? $candidate['environment'] : [];
            $environment[$key] = $value;
            $candidate['environment'] = $environment;
            if ($this->fits($candidate, $budget)) {
                $data = $candidate;
            }
        }

        $this->add($data, 'advisories', [], $budget);
        foreach ($inventory->advisories as $advisory) {
            $id = $this->safeAtom($advisory->identifier);
            $name = $this->safeAtom($advisory->composerName);
            if ($id === null || $name === null) {
                continue;
            }

            $this->append($data, 'advisories', [
                'identifier' => $id,
                'package' => $name,
                'severity' => $advisory->severity->value,
                'affected_versions' => $this->safeAtom($advisory->affectedVersions),
                'fixed_version' => $this->safeAtom($advisory->fixedVersion),
            ], $budget);
        }

        return json_encode($data === [] ? (object) [] : $data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    /**
     * Booleans cannot carry a secret, so they are forwarded unless the fact name looks sensitive.
     * Core's own presence and enumerated-setting facts are named explicitly so that the redaction
     * patterns (which would match "key") do not hide the facts the review most needs.
     */
    private function forwardableFact(string $key, mixed $value): bool
    {
        if (preg_match('/\A[a-z][a-z0-9._-]{0,79}\z/', $key) !== 1) {
            return false;
        }

        if (is_bool($value)) {
            return in_array($key, self::PRESENCE_FACTS, true) || ! $this->unsafe($key);
        }

        // Free-form text may contain secrets; only short enumerated settings from Core are forwarded.
        return in_array($key, self::SETTING_FACTS, true)
            && is_string($value)
            && preg_match('/\A[a-z0-9][a-z0-9._-]{0,39}\z/i', $value) === 1
            && ! $this->unsafe($value);
    }

    private function safeAtom(?string $value): ?string
    {
        if ($value === null || strlen($value) > 160 || preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9._+\/*^~<>=|, -]*\z/', $value) !== 1 || $this->unsafe($value)) {
            return null;
        }

        return $value;
    }

    private function unsafe(string $value): bool
    {
        $patterns = config('capell-security-analyser.redaction_patterns', []);
        $mandatory = ['~key|token|secret|password|credential|dsn~i', '~[a-z][a-z0-9+.-]*://[^\s/@]+:[^\s/@]+@~i', '~bearer\s+|sk-|ghp_|github_pat_~i'];
        if (! is_array($patterns)) {
            return true;
        }

        return array_any([...$mandatory, ...$patterns], fn ($pattern): bool => ! is_string($pattern) || @preg_match($pattern, $value) !== 0);
    }

    /** @param array<string, mixed> $data */
    private function add(array &$data, string $key, mixed $value, int $budget): void
    {
        $candidate = $data;
        $candidate[$key] = $value;
        if ($this->fits($candidate, $budget)) {
            $data = $candidate;
        }
    }

    /** @param array<string, mixed> $data */
    private function append(array &$data, string $key, mixed $value, int $budget): void
    {
        if (! isset($data[$key])) {
            return;
        }

        $candidate = $data;
        $section = is_array($candidate[$key]) ? $candidate[$key] : [];
        $section[] = $value;
        $candidate[$key] = $section;
        if ($this->fits($candidate, $budget)) {
            $data = $candidate;
        }
    }

    /** @param array<string, mixed> $data */
    private function fits(array $data, int $budget): bool
    {
        return strlen(json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)) <= $budget;
    }
}
