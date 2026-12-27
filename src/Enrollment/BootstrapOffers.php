<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Enrollment;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use SineMacula\Laravel\Mfa\Context\CallerContext;
use SineMacula\Laravel\Mfa\Context\CallerContextResolver;
use SineMacula\Laravel\Mfa\Context\PendingContext;
use SineMacula\Laravel\Mfa\Context\SessionFirstFactor;
use SineMacula\Laravel\Mfa\Contracts\ActiveStateResolver;
use SineMacula\Laravel\Mfa\Contracts\CodeDeliveryDriver;
use SineMacula\Laravel\Mfa\Database\ConfiguredModels;
use SineMacula\Laravel\Mfa\Drivers\DriverResolver;
use SineMacula\Laravel\Mfa\Enums\PendingAction;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\Proofs\Proof;
use SineMacula\Laravel\Mfa\Support\FactorStateTransaction;

/**
 * The types a pending session could enrol as its first factor. Read without the
 * lock and advisory: enrolling judges everything again.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class BootstrapOffers
{
    /**
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  \Illuminate\Contracts\Config\Repository  $config
     * @param  \SineMacula\Laravel\Mfa\Context\CallerContextResolver  $callers
     * @param  \SineMacula\Laravel\Mfa\Context\SessionFirstFactor  $firstFactors
     * @param  \SineMacula\Laravel\Mfa\Enrollment\EnrollmentAuthority  $authority
     */
    public function __construct(

        /** Seams are resolved on every call. */
        private Container $container,

        /** Read on every call. */
        private Repository $config,

        /** Resolves who the request serves. */
        private CallerContextResolver $callers,

        /** Reads the session's first factor. */
        private SessionFirstFactor $firstFactors,

        /** The rules an enrolment is held to. */
        private EnrollmentAuthority $authority,
    ) {}

    /**
     * None for an active session, whose enrolment the bound gate authorises.
     *
     * @param  \SineMacula\Laravel\Mfa\Context\CallerContext  $context
     * @return list<string>
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \SineMacula\Laravel\Mfa\Exceptions\InvalidModelException
     * @throws \SineMacula\Laravel\Mfa\Exceptions\UnsupportedIdentifierException
     */
    public function types(CallerContext $context): array
    {
        $pending = $this->callers->resolve($context, PendingAction::CONFIRM_BOOTSTRAP_ENROLLMENT)?->pending;

        if ($pending === null || !$pending->expiresAt->isFuture() || !$this->container->make(ActiveStateResolver::class)->isActive($pending->identity)) {
            return [];
        }

        $factors     = FactorStateTransaction::snapshot($pending->identity, new (ConfiguredModels::factor($this->config)));
        $types       = $this->authority->bootstrapTypes($pending, $factors);
        $firstFactor = $types === [] ? null : $this->firstFactors->ofPending($pending->identity, $pending);

        return $firstFactor === null
            ? []
            : array_values(array_filter($types, fn (string $type): bool => $this->canEnroll($pending, $type, $firstFactor)));
    }

    /**
     * A passkey's registration confirms it, so needs no action to start. A
     * delivered type is not judged, as its destination is not known yet.
     *
     * @param  \SineMacula\Laravel\Mfa\Context\PendingContext  $pending
     * @param  string  $type
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $firstFactor
     * @return bool
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     */
    private function canEnroll(PendingContext $pending, string $type, Proof $firstFactor): bool
    {
        if ($type !== PasskeyAssertions::TYPE && !$pending->allows(PendingAction::START_BOOTSTRAP_ENROLLMENT)) {
            return false;
        }

        $driver = $this->container->make(DriverResolver::class)->fromContainer($this->container, $type);

        return $driver->channelKind()->carriesFactor() && ($driver instanceof CodeDeliveryDriver || $this->authority->mayFollow($firstFactor, $driver, null));
    }
}
