<?php

declare(strict_types=1);

namespace Capell\SecurityAnalyser\Exceptions;

use RuntimeException;
use Throwable;

/**
 * Raised when the provider review cannot be trusted (provider failure, refused
 * or malformed output). Core records the analyser as failed and keeps earlier
 * analyser findings open instead of resolving them against an empty result.
 * The message never carries the prompt or the provider response.
 */
final class SecurityAnalyserReviewFailedException extends RuntimeException
{
    public static function because(Throwable $previous): self
    {
        return new self('The security analyser review failed: ' . $previous::class, 0, $previous);
    }
}
