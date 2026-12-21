<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Lifecycle;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Mfa\Applications\ApplicationSettings;
use SineMacula\Laravel\Mfa\Attempts\LockedFactors;
use SineMacula\Laravel\Mfa\Contracts\ActiveTenantResolver;
use SineMacula\Laravel\Mfa\Contracts\EloquentFactor;
use SineMacula\Laravel\Mfa\Contracts\Factor;
use SineMacula\Laravel\Mfa\Contracts\IdentityRequirement;
use SineMacula\Laravel\Mfa\Contracts\LastFactorPolicy;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\TenantRequirement;
use SineMacula\Laravel\Mfa\Enums\RequirementMode;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssociations;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Requirements\Requirement;

/**
 * While the application the removal is made from requires a factor, refuses
 * removing the last one it accepts, so required MFA cannot be turned off by the
 * person it applies to. Other applications and tenants are not considered.
 * Takes no lock, so it can be asked before the identity's lock and under it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RequiredFactorPolicy implements LastFactorPolicy
{
    /**
     * @param  \Illuminate\Contracts\Config\Repository  $config
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  \SineMacula\Laravel\Mfa\Passkeys\PasskeyAssociations  $associations
     */
    public function __construct(

        /** Read on every call so a changed application applies. */
        private Repository $config,

        /** The identity and tenant seams are resolved on every call. */
        private Container $container,

        /** A passkey factor is usable only with its association. */
        private PasskeyAssociations $associations,
    ) {}

    /**
     * @formatter:off
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @param  \SineMacula\Laravel\Mfa\Contracts\Factor  $factor
     * @param  \Illuminate\Database\Eloquent\Collection<int, \Illuminate\Database\Eloquent\Model&\SineMacula\Laravel\Mfa\Contracts\EloquentFactor>  $factors
     * @return bool
     *
     * @formatter:on
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \SineMacula\Laravel\Mfa\Exceptions\UnsupportedIdentifierException
     */
    #[\Override]
    public function allowsRemoval(MultiFactorAuthenticatable $identity, string $application, Factor $factor, Collection $factors): bool
    {
        $settings = new ApplicationSettings($this->config, $application);

        if (!$this->isRequired($identity, $application, $settings)) {
            return true;
        }

        $removed   = LockedFactors::idOf($factor);
        $types     = $settings->types();
        $remaining = $factors->filter(
            static fn (EloquentFactor&Model $other): bool => LockedFactors::idOf($other) !== $removed
                && $other->isConfirmed()
                && $other->getDisabledAt() === null
                && in_array($other->getType(), $types, true),
        );

        [$passkeys, $others] = $remaining->partition(static fn (EloquentFactor&Model $other): bool => $other->getType() === PasskeyAssertions::TYPE);

        return $others->isNotEmpty() || $this->associations->associatesAny($passkeys, ProofOwner::of($identity));
    }

    /**
     * Required by the application's own setting, the bound identity requirement
     * or the active tenant's.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @param  \SineMacula\Laravel\Mfa\Applications\ApplicationSettings  $settings
     * @return bool
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     */
    private function isRequired(MultiFactorAuthenticatable $identity, string $application, ApplicationSettings $settings): bool
    {
        if ($settings->requirement() === RequirementMode::ALWAYS) {
            return true;
        }

        $parts  = [$this->container->make(IdentityRequirement::class)->requirementFor($identity, $application)];
        $tenant = $this->container->make(ActiveTenantResolver::class)->activeTenant($identity, $application);

        if ($tenant !== null) {
            $parts[] = $this->container->make(TenantRequirement::class)->requirementFor($identity, $application, $tenant);
        }

        return !Requirement::strictest(...$parts)->isEmpty();
    }
}
