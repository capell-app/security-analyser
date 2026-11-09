<?php

declare(strict_types=1);

use Capell\SecurityAnalyser\Providers\SecurityAnalyserServiceProvider;

it('exposes the package service provider', function (): void {
    expect(class_exists(SecurityAnalyserServiceProvider::class))->toBeTrue();
});
