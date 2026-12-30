<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Events;

/**
 * Dispatched when a deleted identity's factors and recovery codes go with it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class IdentityForgotten extends ContextEvent
{
    /**
     * @param  array<string, int|string|null>  $context
     * @param  int  $factors
     * @param  int  $recoveryCodes
     * @param  list<string>  $factorTypes
     * @param  ?\SineMacula\Laravel\Mfa\Events\Actor  $actor
     */
    public function __construct(

        // Who and what the event is about.
        array $context,

        /** How many factors were deleted, unconfirmed ones included. */
        public int $factors,

        /** How many recovery codes were deleted, used ones included. */
        public int $recoveryCodes,

        /** The deleted factors' types, each once, in alphabetical order. */
        public array $factorTypes,

        /** Who asked for it, when the caller named them. */
        public ?Actor $actor = null,
    ) {
        parent::__construct($context);
    }
}
