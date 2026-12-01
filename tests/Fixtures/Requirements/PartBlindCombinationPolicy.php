<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Requirements;

use SineMacula\Laravel\Mfa\Assurance\Channel;
use SineMacula\Laravel\Mfa\Assurance\DefaultCombinationPolicy;
use SineMacula\Laravel\Mfa\Assurance\Evaluation;
use SineMacula\Laravel\Mfa\Contracts\CombinationPolicy;
use SineMacula\Laravel\Mfa\Enums\RequirementPart;
use SineMacula\Laravel\Mfa\Proofs\Proof;
use SineMacula\Laravel\Mfa\Requirements\Requirement;

/**
 * A policy written before the `unrestricted` part: it answers as the default
 * policy does, leaving that part out of both lists.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class PartBlindCombinationPolicy implements CombinationPolicy
{
    /**
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $firstFactor
     * @param  \SineMacula\Laravel\Mfa\Assurance\Channel  $factor
     * @return bool
     */
    #[\Override]
    public function accepts(Proof $firstFactor, Channel $factor): bool
    {
        return (new DefaultCombinationPolicy)->accepts($firstFactor, $factor);
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Requirements\Requirement  $requirement
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  ...$proofs
     * @return \SineMacula\Laravel\Mfa\Assurance\Evaluation
     */
    #[\Override]
    public function evaluate(Requirement $requirement, Proof ...$proofs): Evaluation
    {
        $evaluation = (new DefaultCombinationPolicy)->evaluate($requirement, ...$proofs);
        $known      = static fn (RequirementPart $part): bool => $part !== RequirementPart::UNRESTRICTED;

        return new Evaluation(
            accepted: $evaluation->accepted,
            multifactor: $evaluation->multifactor,
            level: $evaluation->level,
            phishingResistant: $evaluation->phishingResistant,
            restricted: $evaluation->restricted,
            amr: $evaluation->amr,
            met: array_values(array_filter($evaluation->met, $known)),
            unmet: array_values(array_filter($evaluation->unmet, $known)),
            multifactorAt: $evaluation->multifactorAt,
        );
    }
}
