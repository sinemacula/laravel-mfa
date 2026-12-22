<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Lifecycle;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Mfa\Applications\ApplicationSettings;
use SineMacula\Laravel\Mfa\Attempts\LockedFactors;
use SineMacula\Laravel\Mfa\Contracts\EloquentFactor;
use SineMacula\Laravel\Mfa\Contracts\Factor;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssociations;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;

/**
 * Whether removing a factor leaves the applications that require one covered. A
 * factor covers an application while confirmed, not disabled, of a type the
 * application enables and, for a passkey, associated.
 *
 * Takes no lock, and reads the passkeys' associations in one query.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class FactorCoverage
{
    /**
     * @param  \Illuminate\Contracts\Config\Repository  $config
     * @param  \SineMacula\Laravel\Mfa\Passkeys\PasskeyAssociations  $associations
     */
    public function __construct(

        /** Read on every call so a changed application applies. */
        private Repository $config,

        /** A passkey factor is usable only with its association. */
        private PasskeyAssociations $associations,
    ) {}

    /**
     * Asked with the applications that require a factor of the identity.
     *
     * Refused when an application that accepts the factor's type would keep no
     * cover, even if the factor is disabled, as an unlock may restore it. Also
     * refused when no confirmed factor would remain, since a sign-in could then
     * enrol one on its first factor alone.
     *
     * @formatter:off
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  list<string>  $applications
     * @param  \SineMacula\Laravel\Mfa\Contracts\Factor  $factor
     * @param  \Illuminate\Database\Eloquent\Collection<int, \Illuminate\Database\Eloquent\Model&\SineMacula\Laravel\Mfa\Contracts\EloquentFactor>  $factors
     * @return bool
     *
     * @formatter:on
     *
     * @throws \InvalidArgumentException
     * @throws \SineMacula\Laravel\Mfa\Exceptions\UnsupportedIdentifierException
     */
    public function allowsRemoval(MultiFactorAuthenticatable $identity, array $applications, Factor $factor, Collection $factors): bool
    {
        if ($applications === []) {
            return true;
        }

        $removed   = LockedFactors::idOf($factor);
        $remaining = $factors->filter(static fn (EloquentFactor&Model $other): bool => LockedFactors::idOf($other) !== $removed && $other->isConfirmed());

        if ($remaining->isEmpty()) {
            return false;
        }

        $covered = $this->coveredTypes($remaining, ProofOwner::of($identity));

        $uncovered = array_filter($applications, function (string $application) use ($factor, $covered): bool {
            $accepted = (new ApplicationSettings($this->config, $application))->types();

            return in_array($factor->getType(), $accepted, true) && array_intersect($accepted, $covered) === [];
        });

        return $uncovered === [];
    }

    /**
     * The types with a usable factor.
     *
     * @formatter:off
     *
     * @param  \Illuminate\Database\Eloquent\Collection<int, \Illuminate\Database\Eloquent\Model&\SineMacula\Laravel\Mfa\Contracts\EloquentFactor>  $factors
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofOwner  $owner
     * @return list<string>
     *
     * @formatter:on
     */
    private function coveredTypes(Collection $factors, ProofOwner $owner): array
    {
        $usable    = $factors->filter(static fn (EloquentFactor&Model $factor): bool => $factor->getDisabledAt() === null);
        $isPasskey = static fn (EloquentFactor&Model $factor): bool => $factor->getType() === PasskeyAssertions::TYPE;

        $types = array_values($usable->reject($isPasskey)->map(static fn (EloquentFactor&Model $factor): string => $factor->getType())->all());

        return $this->associations->associatesAny($usable->filter($isPasskey), $owner) ? [...$types, PasskeyAssertions::TYPE] : $types;
    }
}
