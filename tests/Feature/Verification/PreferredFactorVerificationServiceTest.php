<?php

declare(strict_types = 1);

namespace Tests\Feature\Verification;

use Carbon\Carbon;
use Carbon\CarbonImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\PendingAction;
use SineMacula\Laravel\Mfa\Testing\AuthenticatorApp;
use SineMacula\Laravel\Mfa\Verification\FactorOffers;
use SineMacula\Laravel\Mfa\Verification\Submission;
use SineMacula\Laravel\Mfa\Verification\SubmissionRoutes;
use SineMacula\Laravel\Mfa\Verification\VerificationService;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Verification\Concerns\ArrangesVerification;
use Tests\TestCase;

/**
 * A code for the preferred factor of a type is checked against that one factor
 * alone, chosen as the offers rank them.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(VerificationService::class)]
#[CoversClass(FactorOffers::class)]
#[CoversClass(SubmissionRoutes::class)]
final class PreferredFactorVerificationServiceTest extends TestCase
{
    use ArrangesVerification;

    /** @var string A secret other than the authenticator app's. */
    private const string OTHER_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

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
     */
    #[\Override]
    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    /**
     * With none of the type marked preferred, the oldest.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testTheBestFactorOfTheTypeVerifies(): void
    {
        $user = $this->signedInPerson();

        $this->emailFactor($user, attributes: ['preferred' => true]);

        $newer  = $this->totpFactor($user, ['secret' => self::OTHER_SECRET]);
        $oldest = $this->totpFactor($user);

        $oldest->forceFill(['created_at' => CarbonImmutable::now()->subHour()])->save();

        $result = $this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', AuthenticatorApp::code($oldest)));

        self::assertTrue($result->isVerified());
        self::assertNotNull($oldest->fresh()?->last_used_at);
        self::assertNull($newer->fresh()?->last_used_at);
    }

    /**
     * A code from another factor of the type fails, counted once against the
     * one chosen.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNoOtherFactorOfTheTypeIsTried(): void
    {
        $user      = $this->signedInPerson();
        $other     = $this->totpFactor($user, ['secret' => self::OTHER_SECRET]);
        $preferred = $this->totpFactor($user, ['preferred' => true]);

        $this->forgetReports();

        $result = $this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', AuthenticatorApp::code($other)));

        self::assertSame(FailureReason::INVALID_CODE, $result->reason);
        self::assertSame(1, $this->factorRun($preferred));
        self::assertSame(0, $this->factorRun($other));
        self::assertSame(1, $this->identityRun($user));
        self::assertCount(1, $this->reported);
    }

    /**
     * One that could not be offered is passed over for one that could.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAPreferredFactorThatCannotVerifyIsPassedOver(): void
    {
        $user   = $this->signedInPerson();
        $usable = $this->totpFactor($user);

        $this->totpFactor($user, ['preferred' => true, 'secret' => self::OTHER_SECRET, 'disabled_at' => CarbonImmutable::now()]);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', AuthenticatorApp::code($usable)))->isVerified());
    }

    /**
     * It is not passed over for another of the type.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testALockedPreferredFactorIsLocked(): void
    {
        $user  = $this->signedInPerson();
        $other = $this->totpFactor($user, ['secret' => self::OTHER_SECRET]);

        $this->totpFactor($user, ['preferred' => true, 'locked_until' => CarbonImmutable::now()->addMinutes(15)]);

        $result = $this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', AuthenticatorApp::code($other)));

        self::assertSame(FailureReason::LOCKED, $result->reason);
        self::assertNull($other->fresh()?->last_used_at);
    }

    /**
     * Without it allowing the listing of factors.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAPendingSessionThatMayVerifyIsServed(): void
    {
        $user   = $this->person();
        $factor = $this->totpFactor($user);

        $this->pendingSession($user, actions: [PendingAction::VERIFY]);
        $this->beginSignIn($user, self::PENDING);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', AuthenticatorApp::code($factor)))->isVerified());
    }

    /**
     * Before any factor is looked for.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAPendingSessionThatMayNotVerifyIsRefused(): void
    {
        $user   = $this->person();
        $factor = $this->totpFactor($user);

        $this->pendingSession($user, actions: [PendingAction::LIST_FACTORS]);

        $result = $this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', AuthenticatorApp::code($factor)));

        self::assertSame(FailureReason::ACTION_NOT_ALLOWED, $result->reason);
        self::assertSame(0, $this->factorRun($factor));
    }

    /**
     * Pending, disabled or of another type: none can verify.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNoFactorOfTheTypeThatCanVerifyIsNoFactor(): void
    {
        $user = $this->signedInPerson();

        $this->totpFactor($user, ['status' => 'pending', 'confirmed_at' => null]);
        $this->totpFactor($user, ['disabled_at' => CarbonImmutable::now()]);
        $this->emailFactor($user);

        $this->forgetReports();

        self::assertSame(FailureReason::NO_FACTOR, $this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', '000000'))->reason);
        self::assertSame(FailureReason::NO_FACTOR, $this->failureReported()->reason);
        self::assertSame(0, $this->identityRun($user));
    }

    /**
     * Before any factor is looked for.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testATypeTheApplicationDoesNotEnableIsRefused(): void
    {
        $this->signedInPerson();
        $this->enableApplication(['types' => ['email']]);

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', '000000'))->reason);
    }

    /**
     * Whether or not the application enables the type.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnInactiveIdentityIsRefused(): void
    {
        $this->enableApplication(['types' => ['email']]);

        $identity = new NonEloquentIdentity(active: false);

        $this->actingAs($identity);

        $this->container()->make(ProofStore::class)->begin($identity, self::APPLICATION, self::SESSION);

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->mfa()->verify(Callers::current(), Submission::preferredFactor('totp', '000000'))->reason);
        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->failureReported()->reason);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function typesTakingNoCodeOfTheirOwn(): iterable
    {
        yield 'delivered' => ['email'];
        yield 'passkey' => ['passkey'];
        yield 'unknown' => ['unknown'];
    }

    /**
     * It is a misuse of the API, not a failed verification.
     *
     * @param  string  $type
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    #[DataProvider('typesTakingNoCodeOfTheirOwn')]
    public function testATypeTakingNoCodeOfItsOwnIsRejected(string $type): void
    {
        $this->totpFactor($this->signedInPerson());

        $this->expectException(\InvalidArgumentException::class);

        $this->mfa()->verify(Callers::current(), Submission::preferredFactor($type, '000000'));
    }
}
