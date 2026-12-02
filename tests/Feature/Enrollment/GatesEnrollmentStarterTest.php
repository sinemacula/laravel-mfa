<?php

declare(strict_types = 1);

namespace Tests\Feature\Enrollment;

use Carbon\CarbonImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Assurance\Combination;
use SineMacula\Laravel\Mfa\Assurance\DefaultCombinationPolicy;
use SineMacula\Laravel\Mfa\Assurance\Evaluation;
use SineMacula\Laravel\Mfa\Attempts\ChallengeCounters;
use SineMacula\Laravel\Mfa\Codes\PackageChallengeGateway;
use SineMacula\Laravel\Mfa\Context\Caller;
use SineMacula\Laravel\Mfa\Contracts\Factor as ContractFactor;
use SineMacula\Laravel\Mfa\Contracts\FactorDriver;
use SineMacula\Laravel\Mfa\Contracts\FirstFactorResolver;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Contracts\Reauthenticator;
use SineMacula\Laravel\Mfa\Drivers\EmailDriver;
use SineMacula\Laravel\Mfa\Drivers\SmsDriver;
use SineMacula\Laravel\Mfa\Drivers\TotpDriver;
use SineMacula\Laravel\Mfa\Drivers\TotpSettings;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentAuthority;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentConfirmation;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentConfirmer;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentGrant;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentRequest;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentService;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentSettings;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentStart;
use SineMacula\Laravel\Mfa\Enrollment\EnrollmentStarter;
use SineMacula\Laravel\Mfa\Enrollment\GrantAuthority;
use SineMacula\Laravel\Mfa\Enrollment\PendingEnrollments;
use SineMacula\Laravel\Mfa\Enums\AbandonmentCause;
use SineMacula\Laravel\Mfa\Enums\ChannelKind;
use SineMacula\Laravel\Mfa\Enums\CodeCheck;
use SineMacula\Laravel\Mfa\Enums\EnrollmentAuthorization;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\PendingAction;
use SineMacula\Laravel\Mfa\Events\EnrollmentAbandoned;
use SineMacula\Laravel\Mfa\Exceptions\CodeNotSentException;
use SineMacula\Laravel\Mfa\Exceptions\InvalidModelException;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Exceptions\WriteCanceledException;
use SineMacula\Laravel\Mfa\Factors\FactorChannel;
use SineMacula\Laravel\Mfa\Factors\FactorLabel;
use SineMacula\Laravel\Mfa\MfaManager;
use SineMacula\Laravel\Mfa\Models\Enrollment;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Models\IdentityState;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Proofs\ProofStoreCompletion;
use SineMacula\Laravel\Mfa\Proofs\VerificationGeneration;
use SineMacula\Laravel\Mfa\RecoveryCodes\RecoveryCodeIssuance;
use SineMacula\Laravel\Mfa\RecoveryCodes\RecoveryCodeService;
use SineMacula\Laravel\Mfa\Requirements\ConfiguredFreshnessGate;
use SineMacula\Laravel\Mfa\Requirements\ReenrollmentObligation;
use SineMacula\Laravel\Mfa\Requirements\RequirementService;
use SineMacula\Laravel\Mfa\Requirements\SessionReevaluation;
use SineMacula\Laravel\Mfa\Secrets\RevealedSecret;
use SineMacula\Laravel\Mfa\Testing\AuthenticatorApp;
use SineMacula\Laravel\Mfa\Testing\FakeSmsSender;
use SineMacula\Laravel\Mfa\Verification\ProofAcceptance;
use SineMacula\Laravel\Mfa\Verification\Submission;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Drivers\Concerns\DescribesNoChannel;
use Tests\Fixtures\Drivers\NoopFactorDriver;
use Tests\Fixtures\Enrollment\Concerns\ArrangesEnrollment;
use Tests\Fixtures\Factors\FactorSets;
use Tests\Fixtures\Factors\UnwrittenFactor;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Requirements\FixedFirstFactorResolver;
use Tests\Fixtures\Requirements\SignInProofs;
use Tests\Fixtures\Seams\FixedReauthenticator;
use Tests\Fixtures\Seams\FreshReauthenticator;
use Tests\Fixtures\Seams\InterruptingProofStore;
use Tests\TestCase;

/**
 * Every gate before an enrolment starts, from the caller to the limits, refuses
 * with its reason and leaves nothing behind.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(EnrollmentService::class)]
#[CoversClass(EnrollmentStarter::class)]
#[CoversClass(EnrollmentConfirmer::class)]
#[CoversClass(PendingEnrollments::class)]
#[CoversClass(EnrollmentAuthority::class)]
#[CoversClass(GrantAuthority::class)]
#[CoversClass(EnrollmentGrant::class)]
#[CoversClass(EnrollmentRequest::class)]
#[CoversClass(EnrollmentStart::class)]
#[CoversClass(EnrollmentConfirmation::class)]
#[CoversClass(EnrollmentSettings::class)]
#[CoversClass(FactorChannel::class)]
#[CoversClass(FactorLabel::class)]
#[CoversClass(ChallengeCounters::class)]
#[CoversClass(PackageChallengeGateway::class)]
#[CoversClass(CodeNotSentException::class)]
#[CoversClass(ProofAcceptance::class)]
#[CoversClass(ProofStoreCompletion::class)]
#[CoversClass(RecoveryCodeIssuance::class)]
#[CoversClass(RecoveryCodeService::class)]
#[CoversClass(ReenrollmentObligation::class)]
#[CoversClass(SessionReevaluation::class)]
#[CoversClass(ConfiguredFreshnessGate::class)]
#[CoversClass(RequirementService::class)]
#[CoversClass(TotpDriver::class)]
#[CoversClass(TotpSettings::class)]
#[CoversClass(EmailDriver::class)]
#[CoversClass(SmsDriver::class)]
#[CoversClass(MfaManager::class)]
#[CoversClass(Evaluation::class)]
#[CoversClass(Combination::class)]
#[CoversClass(DefaultCombinationPolicy::class)]
final class GatesEnrollmentStarterTest extends TestCase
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
     * Nobody signed in, a machine, a person with no known sign-in, and a
     * pending credential that may not start.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testARequestServingNobodyIsNotFound(): void
    {
        $request = EnrollmentRequest::totp(self::ACCOUNT);

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->startEnrollment(Callers::current(), $request)->reason);

        $this->actingAs(new NonEloquentIdentity(person: false));

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->startEnrollment(Callers::current(), $request)->reason);

        $user = $this->person();

        $this->actingAs($user);

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->startEnrollment(Callers::current(), $request)->reason);

        $this->pendingSession($user, null, [PendingAction::CONFIRM_BOOTSTRAP_ENROLLMENT, PendingAction::SEND_CODE]);

        self::assertSame(FailureReason::ACTION_NOT_ALLOWED, $this->mfa()->startEnrollment(Callers::current(), $request)->reason);
        self::assertSame(0, Factor::query()->count());
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnInactiveIdentityIsRefused(): void
    {
        $identity = new NonEloquentIdentity(active: false);

        $this->actingAs($identity);

        $this->container()->make(ProofStore::class)->begin($identity, self::APPLICATION, self::SESSION);

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);
    }

    /**
     * A passkey, which enrols only from its registration, is refused before its
     * driver is asked.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testATypeThatMayNotStartIsRefused(): void
    {
        $this->enablePasskeys();
        $this->mfa()->extend('noop', fn (): NoopFactorDriver => new NoopFactorDriver);
        $this->enableApplication(['types' => ['email', 'passkey', 'noop']]);
        $this->steppedUpPerson();

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);
        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::of('no_such_type'))->reason);
        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::of('passkey'))->reason);
        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::of('noop'))->reason);
        self::assertSame(1, Factor::query()->count());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function invalidDestinations(): iterable
    {
        yield 'an email address with no at' => ['email', 'person.example.test'];
        yield 'a blank email address' => ['email', '   '];
        yield 'a phone number with no plus' => ['sms', '447700900123'];
        yield 'a phone number with a leading zero' => ['sms', '+07700900123'];
        yield 'a phone number too short' => ['sms', '+1234567'];
        yield 'a phone number too long' => ['sms', '+1234567890123456'];
        yield 'a phone number with letters' => ['sms', '+44770090012a'];
        yield 'a phone number with a trailing line' => ['sms', "+447700900123\n"];
    }

    /**
     * Before anything is stored or sent.
     *
     * @param  string  $type
     * @param  string  $destination
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    #[DataProvider('invalidDestinations')]
    public function testAnInvalidDestinationIsRefused(string $type, string $destination): void
    {
        FakeSmsSender::fake($this->container());

        $this->enableApplication(['types' => ['totp', 'email', 'sms']]);
        $this->steppedUpPerson();

        self::assertSame(FailureReason::INVALID_DESTINATION, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered($type, $destination))->reason);
        self::assertSame(1, Factor::query()->count());
    }

    /**
     * As one with a bad destination.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testADeliveredTypeWithNoDestinationIsRefused(): void
    {
        $this->steppedUpPerson();

        self::assertSame(FailureReason::INVALID_DESTINATION, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::of('email'))->reason);
    }

    /**
     * The account name it shows; its absence is the caller's mistake.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testATypeThatProvisionsNeedsAnAccountName(): void
    {
        $this->steppedUpPerson();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Enrolling the type [totp] needs the account name its authenticator app shows.');

        $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::of('totp'));
    }

    /**
     * Nothing counts against it when one goes ahead.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testTheAddressThrottleRefusesAStart(): void
    {
        config()->set('mfa.attempts.ip_limit', 1);

        $this->steppedUpPerson();

        $first = $this->startedTotp();

        self::assertSame(0, $this->addressHits('127.0.0.1'));

        $this->mfa()->confirmEnrollment(Callers::current(), $this->grantOf($first), $this->wrongCode($first));

        self::assertSame(1, $this->addressHits('127.0.0.1'));

        $start = $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT));

        self::assertSame(FailureReason::LOCKED, $start->reason);
        self::assertNotNull($start->lockedUntil);
        self::assertTrue($this->rowOf($first)->exists);
    }

    /**
     * With when it lifts.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testALockedIdentityIsRefused(): void
    {
        $user  = $this->steppedUpPerson();
        $owner = ProofOwner::of($user);
        $until = CarbonImmutable::now()->addMinutes(5);

        IdentityState::query()->updateOrCreate(['authenticatable_type' => $owner->type, 'authenticatable_id' => $owner->key], ['locked_until' => $until]);

        $start = $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT));

        self::assertSame(FailureReason::LOCKED, $start->reason);
        self::assertSame($until->getTimestamp(), $start->lockedUntil?->getTimestamp());
        self::assertSame(1, Factor::query()->count());
    }

    /**
     * With no time, since the ceiling does not lift by itself.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnIdentityAtTheFailureCeilingIsRefused(): void
    {
        $user  = $this->steppedUpPerson();
        $owner = ProofOwner::of($user);

        IdentityState::query()->updateOrCreate(
            ['authenticatable_type' => $owner->type, 'authenticatable_id' => $owner->key],
            ['consecutive_failures' => 100, 'locked_until' => null],
        );

        $totp = $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT));

        self::assertSame(FailureReason::LOCKED, $totp->reason);
        self::assertNull($totp->lockedUntil);

        $email = $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', self::ADDRESS));

        self::assertSame(FailureReason::LOCKED, $email->reason);
        self::assertNull($email->lockedUntil);
        self::assertSame(1, Factor::query()->count());
        self::assertSame(0, Enrollment::query()->count());
        self::assertSame([], $this->mailbox->sentTo(self::ADDRESS));
    }

    /**
     * With a confirmed factor and no step-up.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFactorWithNoStepUpIsNotFresh(): void
    {
        $user = $this->signedInPerson();

        $this->totpFactor($user, ['application' => self::APPLICATION]);
        $this->recordFirstFactor($user);

        self::assertSame(FailureReason::NOT_FRESH, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);
    }

    /**
     * With no factor, the default reauthenticator refuses, as does any proof
     * not of the current generation's first factor.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFirstFactorNeedsAReauthentication(): void
    {
        $user = $this->signedInPerson();

        $this->recordFirstFactor($user);

        self::assertSame(FailureReason::NOT_FRESH, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);

        $this->container()->instance(Reauthenticator::class, new FixedReauthenticator(SignInProofs::of($user)->inSession('other')->reauthentication()));

        self::assertSame(FailureReason::NOT_FRESH, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);

        $this->container()->instance(Reauthenticator::class, new FixedReauthenticator(SignInProofs::of($user)->inSession(self::SESSION)->reauthentication(10)));

        $start = $this->startedTotp();

        self::assertSame(EnrollmentAuthorization::REAUTHENTICATION, $this->rowOf($start)->authority);
    }

    /**
     * Reading it as pending would let a reauthentication stand in for a
     * confirmed factor's step-up, so the start throws and writes nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAFactorWithAnUnknownStatusStopsTheStart(): void
    {
        $user   = $this->reauthenticatedPerson();
        $stored = $this->totpFactor($user, ['application' => self::APPLICATION]);

        Factor::query()->whereKey($stored->id)->toBase()->update(['status' => 'CONFIRMED']);

        try {
            $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT));

            self::fail('An unknown status must not read as pending.');
        } catch (InvalidModelException $exception) {
            self::assertStringContainsString('[status]', $exception->getMessage());
        }

        self::assertSame([$stored->id], Factor::query()->pluck('id')->all());
        self::assertSame(0, Enrollment::query()->count());
    }

    /**
     * @return void
     */
    public function testAStepUpIsRecordedAsTheAuthority(): void
    {
        $this->steppedUpPerson();

        self::assertSame(EnrollmentAuthorization::STEP_UP, $this->rowOf($this->startedTotp())->authority);
    }

    /**
     * Off by default, then each condition refuses in turn.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testBootstrapHasItsConditions(): void
    {
        $user = $this->person();

        $this->beginSignIn($user, self::PENDING);
        $this->pendingSession($user, null, self::BOOTSTRAP_ACTIONS);

        self::assertSame(FailureReason::MFA_ENROLLMENT_REQUIRED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);

        $this->enableApplication(['bootstrap' => ['enabled' => true, 'types' => ['email']]]);

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);

        $start = $this->startedEmail();

        self::assertSame(EnrollmentAuthorization::BOOTSTRAP, $this->rowOf($start)->authority);

        $this->totpFactor($user);

        self::assertSame(FailureReason::NOT_FRESH, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', self::ADDRESS))->reason);

        // Having a factor to verify, it is told to, whatever bootstrap allows.
        $this->enableApplication();

        self::assertSame(FailureReason::NOT_FRESH, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);
    }

    /**
     * A direct call for a credential lacking it refuses.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testTheAuthorityAsksForTheActionNamed(): void
    {
        $user = $this->bootstrapPerson(actions: [PendingAction::CONFIRM_BOOTSTRAP_ENROLLMENT]);

        $pending = Callers::current()->pending;

        self::assertNotNull($pending);

        $authority = $this->container()->make(EnrollmentAuthority::class);

        try {
            $authority->authorize(new Caller($user, $pending, $pending->application), self::APPLICATION, 'totp', FactorSets::stored(), PendingAction::START_BOOTSTRAP_ENROLLMENT);

            self::fail('A credential lacking the action was expected to be refused.');
        } catch (OperationRefusedException $exception) {
            self::assertSame(FailureReason::NOT_FRESH, $exception->reason);
        }
    }

    /**
     * The factor must be one the policy accepts, and with no known first factor
     * none is.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testBootstrapRefusesACombinationThePolicyDoesNotAccept(): void
    {
        $user = $this->bootstrapPerson();

        $this->pendingSession($user, null, self::BOOTSTRAP_ACTIONS, firstFactor: $this->emailFirstFactor($user, self::PENDING));

        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', self::ADDRESS))->reason);
        self::assertSame(0, Factor::query()->count());

        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', 'other@example.test'))->hasStarted());
        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->hasStarted());

        $this->pendingSession($user, null, self::BOOTSTRAP_ACTIONS, firstFactor: SignInProofs::of($user)->inSession(self::PENDING)->underGeneration(5)->password());

        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);
    }

    /**
     * Only for the first additional factor while its first factor is known; a
     * later one is useful on another sign-in.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnActiveSessionRefusesACombinationOnlyForItsFirstFactor(): void
    {
        config()->set('mfa.codes.resend_cooldown_seconds', 0);

        $user  = $this->signedInPerson();
        $store = $this->container()->make(ProofStore::class);

        $this->container()->instance(Reauthenticator::class, new FreshReauthenticator($store));

        // No first factor known: it may not be judged.
        $this->container()->instance(FirstFactorResolver::class, new FixedFirstFactorResolver(null));
        $this->enableApplication(['first_factor' => null]);

        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', self::ADDRESS))->hasStarted());

        Enrollment::query()->delete();
        Factor::query()->delete();

        $store->record($user, $this->emailFirstFactor($user, self::SESSION));

        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', self::ADDRESS))->reason);
        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', 'other@example.test'))->hasStarted());

        Enrollment::query()->delete();
        Factor::query()->delete();

        $factor = $this->totpFactor($user, ['application' => self::APPLICATION]);

        $this->recordStepUp($user, $factor);

        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', self::ADDRESS))->hasStarted());
    }

    /**
     * Per type and in all.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testTheConfirmedLimitsCountThisApplicationsOnly(): void
    {
        $this->enableApplication(['limits' => ['confirmed' => 2, 'confirmed_per_type' => 1]]);

        $user = $this->steppedUpPerson();

        self::assertSame(FailureReason::LIMIT_REACHED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);
        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', self::ADDRESS))->hasStarted());

        $this->emailFactor($user, 'second@example.test', ['application' => self::APPLICATION]);

        self::assertSame(FailureReason::LIMIT_REACHED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::delivered('email', self::ADDRESS))->reason);

        Factor::query()->where('status', 'confirmed')->update(['application' => 'admin']);

        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->hasStarted());
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testThePendingLimitCountsThisApplicationsLiveOnes(): void
    {
        $this->enableApplication(['limits' => ['pending' => 1]]);
        $this->steppedUpPerson();

        $first = $this->startedEmail();

        self::assertSame(FailureReason::LIMIT_REACHED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);
        self::assertTrue($this->rowOf($first)->exists);

        Enrollment::query()->update(['application' => 'admin']);

        self::assertTrue($this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->hasStarted());
        self::assertSame(2, Enrollment::query()->count());
    }

    /**
     * Between capture and lock.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASignInChangedBeforeTheLockStartsNothing(): void
    {
        $this->steppedUpPerson();

        $this->container()->instance(ProofStore::class, new InterruptingProofStore($this->container()->make(ProofStore::class)));
        $this->forgetReports();

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT))->reason);
        self::assertSame(0, Enrollment::query()->count());
        self::assertSame([], $this->reported);
    }

    /**
     * Allowed when the caller was read, no longer under the lock.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAStartNoLongerAllowedUnderTheLockStartsNothing(): void
    {
        $user   = $this->bootstrapPerson();
        $caller = Callers::current();

        $this->pendingSession($user, null, [PendingAction::CONFIRM_BOOTSTRAP_ENROLLMENT]);
        $this->forgetReports();

        self::assertSame(FailureReason::ACTION_NOT_ALLOWED, $this->mfa()->startEnrollment($caller, EnrollmentRequest::totp(self::ACCOUNT))->reason);
        self::assertSame(0, Enrollment::query()->count());
        self::assertSame([], $this->reported);
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testACanceledSaveStopsTheStart(): void
    {
        $this->steppedUpPerson();

        Factor::creating(static fn (): bool => false);

        $this->expectException(WriteCanceledException::class);

        $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT));
    }

    /**
     * A persistence seam that neither writes it nor throws.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFactorThatWasNotWrittenStopsTheStart(): void
    {
        $this->steppedUpPerson();

        config()->set('mfa.factor.model', UnwrittenFactor::class);

        $this->expectException(WriteCanceledException::class);
        $this->expectExceptionMessage('its enrolment did not start');

        $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::totp(self::ACCOUNT));
    }

    /**
     * Not as a passkey.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testADisabledPasskeyIsADisabledType(): void
    {
        $this->steppedUpPerson();

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->startEnrollment(Callers::current(), EnrollmentRequest::of('passkey'))->reason);
    }

    /**
     * An application's own driver; the secret is returned alone.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testADriverMayKeepASecretWithNoUri(): void
    {
        $this->mfa()->extend('own', fn (): FactorDriver => new class implements FactorDriver {
            use DescribesNoChannel;

            /**
             * @return \SineMacula\Laravel\Mfa\Enums\ChannelKind
             */
            #[\Override]
            public function channelKind(): ChannelKind
            {
                return ChannelKind::AUTHENTICATOR_APP;
            }

            /**
             * @param  \SineMacula\Laravel\Mfa\Contracts\Factor  $factor
             * @return \SineMacula\Laravel\Mfa\Secrets\RevealedSecret
             */
            #[\Override]
            public function startEnrollment(ContractFactor $factor): RevealedSecret
            {
                return new RevealedSecret('own-secret');
            }

            /**
             * @param  \SineMacula\Laravel\Mfa\Contracts\Factor  $factor
             * @param  string  $code
             * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
             * @return \SineMacula\Laravel\Mfa\Enums\CodeCheck
             */
            #[\Override]
            public function verify(ContractFactor $factor, #[\SensitiveParameter] string $code, ProofBinding $binding): CodeCheck
            {
                return $code === 'correct' ? CodeCheck::ACCEPTED : CodeCheck::INVALID;
            }
        });

        $this->enableApplication(['types' => ['totp', 'own']]);
        $this->reauthenticatedPerson();

        $start = $this->started(EnrollmentRequest::of('own'));

        self::assertSame('own-secret', $start->secret?->reveal());
        self::assertNull($start->provisioningUri);
        self::assertSame('own-secret', $this->pendingFactorOf($start)->getSecret());
        self::assertTrue($this->mfa()->confirmEnrollment(Callers::current(), $this->grantOf($start), 'correct')->isConfirmed());
    }

    /**
     * A row whose factor is gone goes quietly and the scan continues; one whose
     * generation moved on goes as expired.
     *
     * @return void
     */
    public function testAStartClearsWhatIsNoLongerLive(): void
    {
        $user  = $this->reauthenticatedPerson();
        $gone  = $this->startedEmail();
        $other = $this->startedTotp();

        Factor::query()->whereKey($gone->factor?->id)->delete();

        $this->forgetReports();

        $next = $this->startedTotp();

        self::assertSame(['EnrollmentAbandoned', 'EnrollmentStarted'], $this->reportedNames());
        self::assertInstanceOf(EnrollmentAbandoned::class, $this->reported[0]);
        self::assertSame(AbandonmentCause::RESTARTED, $this->reported[0]->cause);
        self::assertSame(1, Enrollment::query()->count());
        self::assertNotSame($other->factor?->id, $next->factor?->id);

        VerificationGeneration::advance($user);
        $this->recordFirstFactor($user);
        $this->forgetReports();

        config()->set('mfa.codes.resend_cooldown_seconds', 0);

        $this->startedEmail();

        self::assertSame(['EnrollmentExpired', 'EnrollmentStarted', 'CodeSent'], $this->reportedNames());
    }

    /**
     * The new one is refused until confirmed, then both verify.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFactorBeingReplacedStaysUsableUntilTheNewOneIsConfirmed(): void
    {
        $user = $this->steppedUpPerson();
        $old  = $user->authFactors()->sole();

        self::assertInstanceOf(Factor::class, $old);

        $start = $this->startedTotp();
        $new   = $this->pendingFactorOf($start);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::factor($old->id, AuthenticatorApp::code($old, -1)))->isVerified());
        self::assertSame(FailureReason::NOT_CONFIRMED, $this->mfa()->verify(Callers::current(), Submission::factor($new->id, $this->appCode($start, -1)))->reason);

        self::assertTrue($this->mfa()->confirmEnrollment(Callers::current(), $this->grantOf($start), $this->appCode($start))->isConfirmed());

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::factor($old->id, AuthenticatorApp::code($old)))->isVerified());
        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::factor($new->id, $this->appCode($start, 1)))->isVerified());
    }
}
