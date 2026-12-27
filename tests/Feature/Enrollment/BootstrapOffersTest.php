<?php

declare(strict_types = 1);

namespace Tests\Feature\Enrollment;

use Illuminate\Support\Carbon;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Mfa\Contracts\ActiveStateResolver;
use SineMacula\Laravel\Mfa\Contracts\CombinationPolicy;
use SineMacula\Laravel\Mfa\Enrollment\BootstrapOffers;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentAuthority;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentRequest;
use SineMacula\Laravel\Mfa\Enums\FactorStatus;
use SineMacula\Laravel\Mfa\Enums\PendingAction;
use SineMacula\Laravel\Mfa\MfaManager;
use SineMacula\Laravel\Mfa\Models\Enrollment;
use SineMacula\Laravel\Mfa\Models\Factor;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Drivers\NoopFactorDriver;
use Tests\Fixtures\Enrollment\Concerns\ArrangesEnrollment;
use Tests\Fixtures\Requirements\SignInProofs;
use Tests\TestCase;

/**
 * The types a pending sign-in is told it could enrol, beside what a start then
 * does.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(MfaManager::class)]
#[CoversClass(BootstrapOffers::class)]
#[CoversClass(EnrollmentAuthority::class)]
final class BootstrapOffersTest extends TestCase
{
    use ArrangesEnrollment;

    /**
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->arrangeVerification();
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAPendingSessionIsToldTheTypesItCouldStart(): void
    {
        $this->bootstrapPerson();

        self::assertSame(['totp', 'email'], $this->types());
        self::assertSame(0, Factor::query()->count());
        self::assertSame(0, Enrollment::query()->count());
        self::assertSame([], $this->reported);

        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->hasStarted());
        self::assertSame(['totp', 'email'], $this->types());
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNoneWithoutAPendingSession(): void
    {
        $this->bootstrapPerson();
        $this->noPendingSession();

        self::assertSame([], $this->types());

        $this->reauthenticatedPerson();

        self::assertSame([], $this->types());
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNoneWhileBootstrapIsOff(): void
    {
        $this->bootstrapPerson();
        $this->enableApplication(['bootstrap' => ['enabled' => false, 'types' => ['totp']]]);

        self::assertSame([], $this->types());
    }

    /**
     * Whichever application it was enrolled through, and even if disabled.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNoneOnceTheIdentityHasAConfirmedFactor(): void
    {
        $user   = $this->bootstrapPerson(actions: [PendingAction::LIST_FACTORS, ...self::BOOTSTRAP_ACTIONS]);
        $factor = $this->totpFactor($user, ['application' => 'another']);

        self::assertCount(1, $this->mfa()->offeredFactors(Callers::current()));
        self::assertSame([], $this->types());

        $factor->update(['disabled_at' => Carbon::now()]);

        self::assertSame([], $this->mfa()->offeredFactors(Callers::current()));
        self::assertSame([], $this->types());

        Factor::query()->whereKey($factor->id)->toBase()->update(['status' => FactorStatus::PENDING->value]);

        self::assertSame(['totp', 'email'], $this->types());
    }

    /**
     * A passkey is confirmed by its registration, so needs only that action.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testEachTypeNeedsTheActionsThatEnrolIt(): void
    {
        $this->enablePasskeys();
        $this->bootstrapPerson(actions: [PendingAction::CONFIRM_BOOTSTRAP_ENROLLMENT]);
        $this->enableApplication(['types' => ['totp', 'passkey'], 'bootstrap' => ['enabled' => true, 'types' => ['totp', 'passkey']]]);

        self::assertSame(['passkey'], $this->types());

        $this->bootstrapPerson(actions: [PendingAction::START_BOOTSTRAP_ENROLLMENT]);

        self::assertSame([], $this->types());
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNoneForAnInactiveIdentityOrAnExpiredSession(): void
    {
        $this->bootstrapPerson(minutes: 0);

        self::assertSame([], $this->types());

        $this->bootstrapPerson();

        $inactive = self::createStub(ActiveStateResolver::class);
        $inactive->method('isActive')->willReturn(false);

        $this->container()->instance(ActiveStateResolver::class, $inactive);

        self::assertSame([], $this->types());
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNoneForAnUntrustedFirstFactor(): void
    {
        $user = $this->bootstrapPerson();

        $this->pendingSession($user, null, self::BOOTSTRAP_ACTIONS, firstFactor: SignInProofs::of($user)->inSession(self::PENDING)->underGeneration(5)->password());

        self::assertSame([], $this->types());
    }

    /**
     * A type that carries no factor could never start.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testATypeThatCarriesNoFactorIsLeftOut(): void
    {
        $this->bootstrapPerson();
        $this->mfa()->extend('noop', fn (): NoopFactorDriver => new NoopFactorDriver);
        $this->enableApplication(['types' => ['noop', 'totp'], 'bootstrap' => ['enabled' => true, 'types' => ['noop', 'totp']]]);

        self::assertSame(['totp'], $this->types());
    }

    /**
     * A delivered type stays, as its destination decides.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testATypeThePolicyRefusesIsLeftOut(): void
    {
        $this->bootstrapPerson();

        $policy = self::createStub(CombinationPolicy::class);
        $policy->method('accepts')->willReturn(false);

        $this->container()->instance(CombinationPolicy::class, $policy);

        self::assertSame(['email'], $this->types());
    }

    /**
     * @return list<string>
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    private function types(): array
    {
        return $this->mfa()->bootstrapEnrollmentTypes(Callers::current());
    }
}
