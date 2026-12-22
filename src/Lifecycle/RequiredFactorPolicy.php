<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Lifecycle;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Collection;
use SineMacula\Laravel\Mfa\Applications\ApplicationSettings;
use SineMacula\Laravel\Mfa\Contracts\ActiveTenantResolver;
use SineMacula\Laravel\Mfa\Contracts\Factor;
use SineMacula\Laravel\Mfa\Contracts\IdentityRequirement;
use SineMacula\Laravel\Mfa\Contracts\LastFactorPolicy;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\TenantRequirement;
use SineMacula\Laravel\Mfa\Enums\RequirementMode;
use SineMacula\Laravel\Mfa\Requirements\Requirement;

/**
 * While the application the removal is made from requires a factor, keeps the
 * identity's cover of it (see `FactorCoverage`), so required MFA cannot be
 * turned off by the person it applies to. Other applications and tenants are
 * not considered. Takes no lock, so it can be asked before the identity's lock
 * and under it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RequiredFactorPolicy implements LastFactorPolicy
{
    /**
     * @param  \Illuminate\Contracts\Config\Repository  $config
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  \SineMacula\Laravel\Mfa\Lifecycle\FactorCoverage  $coverage
     */
    public function __construct(

        /** Read on every call so a changed application applies. */
        private Repository $config,

        /** The identity and tenant seams are resolved on every call. */
        private Container $container,

        /** Decides on the factors left. */
        private FactorCoverage $coverage,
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
        $requiring = $this->isRequired($identity, $application) ? [$application] : [];

        return $this->coverage->allowsRemoval($identity, $requiring, $factor, $factors);
    }

    /**
     * Required by the application's own setting, the bound identity requirement
     * or the active tenant's.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @return bool
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     */
    private function isRequired(MultiFactorAuthenticatable $identity, string $application): bool
    {
        if ((new ApplicationSettings($this->config, $application))->requirement() === RequirementMode::ALWAYS) {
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
