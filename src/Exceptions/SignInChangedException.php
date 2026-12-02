<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Exceptions;

use SineMacula\Laravel\Mfa\Enums\FailureReason;

/**
 * Thrown under the factor state lock when the captured sign-in is no longer the
 * request's, or no longer allows the action; the entry point answers with the
 * reason and counts nothing.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class SignInChangedException extends \RuntimeException
{
    /**
     * @param  \SineMacula\Laravel\Mfa\Enums\FailureReason  $reason
     */
    public function __construct(

        /** `not_found` or `action_not_allowed`. */
        public readonly FailureReason $reason,
    ) {
        parent::__construct('The sign-in changed before the identity\'s lock was held.');
    }
}
