<?php

declare(strict_types = 1);

namespace Tests\Feature\Verification;

use Carbon\Carbon;
use Carbon\CarbonImmutable;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Assurance\ObservedProperties;
use SineMacula\Laravel\Mfa\Attempts\ChallengeCounters;
use SineMacula\Laravel\Mfa\Attempts\ChallengeOutcome;
use SineMacula\Laravel\Mfa\Codes\PackageChallengeGateway;
use SineMacula\Laravel\Mfa\Codes\SendResult;
use SineMacula\Laravel\Mfa\Context\CallerContext;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\ChallengeGateway;
use SineMacula\Laravel\Mfa\Contracts\FirstFactorResolver;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Events\CodeSent;
use SineMacula\Laravel\Mfa\Events\VerificationFailed;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Models\Code;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Models\IdentityState;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\Passkeys\UnavailablePasskeyGateway;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\RecoveryCodes\RecoveryCodeService;
use SineMacula\Laravel\Mfa\Secrets\RevealedSecret;
use SineMacula\Laravel\Mfa\Testing\AuthenticatorApp;
use SineMacula\Laravel\Mfa\Verification\ChallengeRequests;
use SineMacula\Laravel\Mfa\Verification\CheckOutcome;
use SineMacula\Laravel\Mfa\Verification\ProofAcceptance;
use SineMacula\Laravel\Mfa\Verification\Submission;
use SineMacula\Laravel\Mfa\Verification\SubmissionRoutes;
use SineMacula\Laravel\Mfa\Verification\VerificationResult;
use SineMacula\Laravel\Mfa\Verification\VerificationService;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Factors\IntegerKeyedFactor;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\RecoveryCodes\CountingHasher;
use Tests\Fixtures\Requirements\FixedFirstFactorResolver;
use Tests\Fixtures\Seams\ScriptedChallengeGateway;
use Tests\Fixtures\Verification\Concerns\ArrangesVerification;
use Tests\TestCase;

/**
 * Every way a verification fails has its reason, one report and the right
 * counting, within the disclosure boundary.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(VerificationService::class)]
#[CoversClass(ProofAcceptance::class)]
#[CoversClass(SubmissionRoutes::class)]
#[CoversClass(CheckOutcome::class)]
#[CoversClass(VerificationResult::class)]
#[CoversClass(PasskeyAssertions::class)]
#[CoversClass(ChallengeOutcome::class)]
#[CoversClass(ChallengeRequests::class)]
#[CoversClass(ChallengeCounters::class)]
#[CoversClass(PackageChallengeGateway::class)]
#[CoversClass(RecoveryCodeService::class)]
#[CoversClass(SendResult::class)]
final class FailureReasonsVerificationServiceTest extends TestCase
{
    use ArrangesVerification;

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
     * Without an MFA-capable person nothing is served or reported.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAGuestIsNotFound(): void
    {
        $result = $this->mfa()->verify(Callers::current(), Submission::recoveryCode('ABCDEFGHJKLM'));

        self::assertSame(FailureReason::NOT_FOUND, $result->reason);
        self::assertSame([], $this->reported);
    }

    /**
     * Same answer and same report.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAMissingAndAForeignFactorAreIndistinguishable(): void
    {
        $other   = $this->person('other@example.test');
        $foreign = $this->totpFactor($other);
        $user    = $this->signedInPerson();

        $missing = $this->mfa()->verify(Callers::current(), Submission::factor('01HZZZZZZZZZZZZZZZZZZZZZZZ', '000000'));
        $event   = $this->failureReported();

        $this->forgetReports();

        $found = $this->mfa()->verify(Callers::current(), Submission::factor($foreign->id, '000000'));

        self::assertSame(FailureReason::NOT_FOUND, $missing->reason);
        self::assertEquals($missing, $found);
        self::assertEquals($event, $this->failureReported());
        self::assertNull($event->factor);
        self::assertNull($event->type);
        self::assertNull($event->challengeId);
        self::assertSame(0, $this->factorRun($foreign));
        self::assertSame(0, $this->identityRun($user));
    }

    /**
     * Nothing is delivered to the other person and nothing is spent.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASendForAMissingOrForeignFactorSendsNothing(): void
    {
        $other   = $this->person('other@example.test');
        $foreign = $this->emailFactor($other, 'other@example.test');

        $this->signedInPerson();

        $missing = $this->mfa()->sendCode(Callers::current(), '01HZZZZZZZZZZZZZZZZZZZZZZZ');
        $found   = $this->mfa()->sendCode(Callers::current(), $foreign->id);

        self::assertSame(FailureReason::NOT_FOUND, $missing->reason);
        self::assertNull($missing->retryAfter);
        self::assertEquals($missing, $found);
        self::assertSame([], $this->mailbox->sent());
        self::assertSame(0, Code::query()->count());
        self::assertSame([], array_filter($this->reported, static fn (object $event): bool => $event instanceof CodeSent));
    }

    /**
     * Neither a string nor an integer.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnUnusableIdIsNotFound(): void
    {
        $this->signedInPerson();

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->verify(Callers::current(), Submission::factor(['1'], '000000'))->reason);
    }

    /**
     * PostgreSQL would refuse to compare the id with an integer key.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testANonIntegerIdOnAnIntegerKeyIsNotFound(): void
    {
        config()->set('mfa.factor.model', IntegerKeyedFactor::class);
        config()->set('mfa.factor.table', 'test_integer_keyed_factors');

        $this->signedInPerson();

        foreach (['abc', '1abc'] as $id) {
            self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->verify(Callers::current(), Submission::factor($id, '000000'))->reason);
            self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->sendCode(Callers::current(), $id)->reason);
        }
    }

    /**
     * Reported as one that never existed.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFactorVanishedUnderTheLockIsNotFound(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);

        self::whenTheLockIsTaken(static function () use ($factor): void {
            Factor::query()->whereKey($factor->id)->delete();
        });

        $result = $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)));
        $event  = $this->failureReported();

        self::assertSame(FailureReason::NOT_FOUND, $result->reason);
        self::assertNull($event->factor);
        self::assertNull($event->type);
        self::assertSame(0, $this->identityRun($user));
    }

    /**
     * Reported and counted nowhere.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnInactiveIdentityIsRefused(): void
    {
        $identity = new NonEloquentIdentity(active: false);

        $this->actingAs($identity);

        $this->container()->make(ProofStore::class)->begin($identity, self::APPLICATION, self::SESSION);

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->mfa()->verify(Callers::current(), Submission::factor('any', '000000'))->reason);
        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->failureReported()->reason);

        $this->forgetReports();

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->mfa()->verify(Callers::current(), Submission::recoveryCode('ABCDEFGHJKLM'))->reason);
        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->failureReported()->reason);
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAPendingFactorIsNotConfirmed(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user, ['status' => 'pending', 'confirmed_at' => null]);

        self::assertSame(FailureReason::NOT_CONFIRMED, $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)))->reason);
        self::assertSame(FailureReason::NOT_CONFIRMED, $this->failureReported()->reason);
        self::assertSame(0, $this->factorRun($factor));
    }

    /**
     * Nothing is sent, checked or counted.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testATypeOffIsRefusedOnEveryRoute(): void
    {
        $user  = $this->signedInPerson();
        $totp  = $this->totpFactor($user);
        $email = $this->emailFactor($user);
        $code  = $this->recoveryCode($user);

        [$challenge, $emailed] = $this->sentCode($email);

        $this->enableApplication(['types' => [], 'recovery_codes' => ['enabled' => false]]);

        $this->forgetReports();

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->verify(Callers::current(), Submission::factor($totp->id, AuthenticatorApp::code($totp)))->reason);
        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->verify(Callers::current(), Submission::challenge($email->id, $challenge, $emailed))->reason);
        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code))->reason);
        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->sendCode(Callers::current(), $email->id)->reason);

        self::assertCount(3, $this->reported);
        self::assertSame(0, $this->factorRun($totp));
        self::assertSame(0, $this->factorRun($email));
        self::assertSame(0, $this->identityRun($user));
    }

    /**
     * A type turned off after the first check is refused on the factor as
     * stored.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testATypeOffUnderTheLockIsRefused(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);

        self::whenTheLockIsTaken(function (): void {
            $this->enableApplication(['types' => ['email']]);
        });

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)))->reason);
        self::assertSame(0, $this->factorRun($factor));
        self::assertSame('totp', $this->failureReported()->type);
    }

    /**
     * With no first factor known nothing is accepted.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFactorNotAcceptedIsRefused(): void
    {
        $this->enableApplication(['first_factor' => ['method' => 'email', 'channel' => 'email']]);

        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);

        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->sendCode(Callers::current(), $factor->id)->reason);
        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, 'any', '000000'))->reason);
        self::assertSame(FailureReason::NOT_ACCEPTED, $this->failureReported()->reason);
        self::assertSame(0, $this->factorRun($factor));
    }

    /**
     * Before any hash is checked.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testARecoveryCodeWithNoFirstFactorIsRefused(): void
    {
        $this->container()->instance(FirstFactorResolver::class, new FixedFirstFactorResolver(null));

        $this->enableApplication(['first_factor' => null]);

        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);
        $code   = $this->recoveryCode($user);

        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)))->reason);

        $this->forgetReports();

        $hasher = new CountingHasher($this->container()->make(Hasher::class));

        $this->container()->instance(Hasher::class, $hasher);

        $result = $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code));

        self::assertSame(FailureReason::NOT_ACCEPTED, $result->reason);
        self::assertSame(0, $hasher->checks());
        self::assertSame(FailureReason::NOT_ACCEPTED, $this->failureReported()->reason);
        self::assertSame(0, $this->identityRun($user));
        self::assertSame(10, $this->mfa()->recoveryCodeStatus(Callers::current())?->remaining);
    }

    /**
     * @return iterable<string, array{0: \SineMacula\Laravel\Mfa\Enums\Purpose, 1: bool}>
     */
    public static function refusedPurposes(): iterable
    {
        yield from [
            'an enrolment, active'        => [Purpose::ENROLLMENT, false],
            'a reauthentication, active'  => [Purpose::REAUTHENTICATE, false],
            'an enrolment, pending'       => [Purpose::ENROLLMENT, true],
            'a reauthentication, pending' => [Purpose::REAUTHENTICATE, true],
            'a step-up, pending'          => [Purpose::STEP_UP, true],
        ];
    }

    /**
     * Nothing is spent.
     *
     * @param  ?\SineMacula\Laravel\Mfa\Enums\Purpose  $purpose
     * @param  bool  $pending
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    #[DataProvider('refusedPurposes')]
    public function testARefusedPurposeSpendsNothing(?Purpose $purpose, bool $pending): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);

        if ($pending) {
            $this->pendingSession($user);
        }

        $result = $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)), $purpose);

        self::assertSame(FailureReason::NOT_ACCEPTED, $result->reason);
        self::assertSame($purpose, $this->failureReported()->purpose);
        self::assertSame(FailureReason::NOT_ACCEPTED, $this->mfa()->sendCode(Callers::current(), $factor->id, $purpose)->reason);
        self::assertNull(Factor::query()->whereKey($factor->id)->sole()->getLastAcceptedStep());
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testARecoveryCodeForAnEnrollmentIsNotAccepted(): void
    {
        $user = $this->signedInPerson();

        $this->totpFactor($user);

        $code   = $this->recoveryCode($user);
        $result = $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code), Purpose::ENROLLMENT);

        self::assertSame(FailureReason::NOT_ACCEPTED, $result->reason);
        self::assertSame(10, $this->mfa()->recoveryCodeStatus(Callers::current())?->remaining);
    }

    /**
     * With the time it lifts, counting nothing.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testATimedLockoutCarriesItsTime(): void
    {
        $user   = $this->signedInPerson();
        $until  = CarbonImmutable::now()->addHour();
        $factor = $this->totpFactor($user, ['consecutive_failures' => 5, 'locked_until' => $until]);

        $result = $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)));

        self::assertSame(FailureReason::LOCKED, $result->reason);
        self::assertSame($until->getTimestamp(), $result->lockedUntil?->getTimestamp());
        self::assertSame(5, $this->factorRun($factor));
        self::assertSame(FailureReason::LOCKED, $this->failureReported()->reason);
    }

    /**
     * It does not lift by itself; a failure that reaches the ceiling is a plain
     * failure.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFactorAtTheCeilingIsLockedWithNoTime(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user, ['disabled_at' => CarbonImmutable::now()]);

        $result = $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)));

        self::assertSame(FailureReason::LOCKED, $result->reason);
        self::assertNull($result->lockedUntil);
        self::assertSame(FailureReason::LOCKED, $this->failureReported()->reason);
    }

    /**
     * A usable factor can still recover the identity.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnIdentityAtTheCeilingBlocksRecoveryCodesOnly(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);
        $code   = $this->recoveryCode($user);

        IdentityState::query()->where('authenticatable_id', (string) $user->id)->update(['consecutive_failures' => 100]);

        $result = $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code));

        self::assertSame(FailureReason::LOCKED, $result->reason);
        self::assertNull($result->lockedUntil);
        self::assertSame(FailureReason::LOCKED, $this->failureReported()->reason);
        self::assertSame('recovery_code', $this->failureReported()->type);
        self::assertSame(10, $this->mfa()->recoveryCodeStatus(Callers::current())?->remaining);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)))->isVerified());
        self::assertSame(0, $this->identityRun($user));
    }

    /**
     * One code is spent and the identity's run ends; the factor stays disabled.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testARecoveryCodeRedeemsWhenTheOnlyFactorIsDisabled(): void
    {
        $user     = $this->signedInPerson();
        $factor   = $this->totpFactor($user);
        $code     = $this->recoveryCode($user);
        $disabled = CarbonImmutable::now()->subMinute();

        Factor::query()->whereKey($factor->id)->update(['disabled_at' => $disabled]);
        IdentityState::query()->where('authenticatable_id', (string) $user->id)->update(['consecutive_failures' => 3]);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::recoveryCode($code))->isVerified());
        self::assertSame(9, $this->mfa()->recoveryCodeStatus(Callers::current())?->remaining);
        self::assertSame(0, $this->identityRun($user));
        self::assertSame($disabled->getTimestamp(), Factor::query()->whereKey($factor->id)->sole()->getDisabledAt()?->getTimestamp());
    }

    /**
     * Redeemed, counted and replaced across the applications that accept
     * codes; one that does not spends nothing.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testOneSetIsSharedAcrossTheApplicationsThatAcceptRecoveryCodes(): void
    {
        $first = ['method' => 'password', 'channel' => 'password'];

        config()->set('mfa.applications.api', ['types' => ['totp'], 'recovery_codes' => ['enabled' => true], 'first_factor' => $first]);
        config()->set('mfa.applications.admin', ['types' => ['totp'], 'recovery_codes' => ['enabled' => false], 'first_factor' => $first]);

        $user    = $this->signedInPerson();
        $service = $this->container()->make(RecoveryCodeService::class);
        $store   = $this->container()->make(ProofStore::class);

        $this->totpFactor($user);

        $codes = array_map(static fn (RevealedSecret $code): string => $code->reveal(), $service->generate($user, self::APPLICATION));
        $api   = CallerContext::forIdentity($user, 'api');
        $admin = CallerContext::forIdentity($user, 'admin');

        $store->begin($user, 'api', 'sign-in-api');
        $store->begin($user, 'admin', 'sign-in-admin');

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->verify($admin, Submission::recoveryCode($codes[0]))->reason);
        self::assertSame(10, $this->mfa()->recoveryCodeStatus($api)?->remaining);

        self::assertTrue($this->mfa()->verify($api, Submission::recoveryCode($codes[0]))->isVerified());
        self::assertSame(1, $this->mfa()->recoveryCodeStatus($api)?->generation);
        self::assertSame(9, $this->mfa()->recoveryCodeStatus(Callers::current())?->remaining);

        $replacement = $service->generate($user, 'api');
        $status      = $this->mfa()->recoveryCodeStatus(Callers::current());

        self::assertSame(2, $status->generation);
        self::assertSame(10, $status->remaining);
        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::recoveryCode($codes[1]))->reason);
        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::recoveryCode($replacement[0]->reveal()))->isVerified());
    }

    /**
     * In the lockout's own words, timed or at the ceiling.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testARecoveryCodeRefusedByALockoutSaysWhy(): void
    {
        $user = $this->signedInPerson();

        $this->totpFactor($user);

        $code = $this->recoveryCode($user);

        IdentityState::query()->where('authenticatable_id', (string) $user->id)->update(['consecutive_failures' => 100]);

        self::assertSame(
            'The identity has reached the failure ceiling across its factors and recovery codes.',
            $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code))->detail,
        );

        IdentityState::query()->where('authenticatable_id', (string) $user->id)->update([
            'consecutive_failures' => 1,
            'locked_until'         => CarbonImmutable::now()->addMinutes(15),
        ]);

        self::assertSame(
            'The identity is locked after too many failed attempts across its factors.',
            $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code))->detail,
        );
    }

    /**
     * With the time its window ends, before anything else runs, reported with
     * what was tried.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAThrottledAddressCarriesItsTime(): void
    {
        config()->set('mfa.attempts.ip_limit', 1);

        $this->requestFrom('203.0.113.9');

        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);

        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, '000000'))->reason);

        $this->forgetReports();

        $result = $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)));
        $event  = $this->failureReported();

        self::assertSame(FailureReason::LOCKED, $result->reason);
        self::assertSame(CarbonImmutable::now()->addSeconds(900)->getTimestamp(), $result->lockedUntil?->getTimestamp());
        self::assertSame($factor->id, $event->factor?->id);
        self::assertSame(1, $this->factorRun($factor));
        self::assertSame(FailureReason::LOCKED, $this->mfa()->sendCode(Callers::current(), $this->emailFactor($user)->id)->reason);
        self::assertSame(1, $this->addressHits('203.0.113.9'));
    }

    /**
     * Counted nowhere.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testARecoveryCodeWithNoFactorIsRefused(): void
    {
        $user = $this->signedInPerson();

        self::assertSame(FailureReason::NO_FACTOR, $this->mfa()->verify(Callers::current(), Submission::recoveryCode('ABCDEFGHJKLM'))->reason);
        self::assertSame(FailureReason::NO_FACTOR, $this->failureReported()->reason);
        self::assertSame(0, $this->identityRun($user));
    }

    /**
     * On every route, counted once.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAWrongCodeIsInvalidAndCounted(): void
    {
        $this->enablePasskeys(FailureReason::INVALID_CODE);

        $user  = $this->signedInPerson();
        $totp  = $this->totpFactor($user);
        $email = $this->emailFactor($user);
        $key   = $this->passkeyFactor($user);

        [$challenge] = $this->sentCode($email);

        $this->forgetReports();

        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::factor($totp->id, 'x'))->reason);
        self::assertSame(1, $this->factorRun($totp));

        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::challenge($email->id, $challenge, 'x'))->reason);
        self::assertSame(1, $this->factorRun($email));

        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::assertion($key->id, ['id' => self::CREDENTIAL]))->reason);
        self::assertSame(1, $this->factorRun($key));

        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::recoveryCode('ABCDEFGHJKLM'))->reason);

        self::assertSame(4, $this->identityRun($user));
        self::assertCount(4, $this->reported);
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnExpiredOrSpentChallengeIsExpiredAndCounted(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);

        [$challenge, $code] = $this->sentCode($factor);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, $code))->isVerified());

        self::assertSame(FailureReason::EXPIRED, $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, 'other'))->reason);
        self::assertSame(1, $this->factorRun($factor));

        [$next] = $this->sentCode($factor);

        Carbon::setTestNow(CarbonImmutable::now()->addHour());

        self::assertSame(FailureReason::EXPIRED, $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $next, 'other'))->reason);
        self::assertSame(2, $this->factorRun($factor));
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAChallengeOutOfAttemptsIsExpiredAndCounted(): void
    {
        config()->set('mfa.codes.max_attempts', 1);

        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);

        [$challenge, $code] = $this->sentCode($factor);

        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, 'wrong'))->reason);
        self::assertSame(FailureReason::EXPIRED, $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, $code))->reason);
        self::assertSame(2, $this->factorRun($factor));
    }

    /**
     * A used code, TOTP step or assertion; a wrong TOTP code stays invalid.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAReplayIsReplayedAndCounted(): void
    {
        $this->enablePasskeys();

        $user  = $this->signedInPerson();
        $email = $this->emailFactor($user);
        $totp  = $this->totpFactor($user);
        $key   = $this->passkeyFactor($user);

        [$challenge, $code] = $this->sentCode($email);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::challenge($email->id, $challenge, $code))->isVerified());
        self::assertSame(FailureReason::REPLAYED, $this->mfa()->verify(Callers::current(), Submission::challenge($email->id, $challenge, $code))->reason);
        self::assertSame(1, $this->factorRun($email));

        $step = AuthenticatorApp::code($totp);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::factor($totp->id, $step))->isVerified());
        self::assertSame(FailureReason::REPLAYED, $this->mfa()->verify(Callers::current(), Submission::factor($totp->id, $step))->reason);
        self::assertSame(1, $this->factorRun($totp));

        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::factor($totp->id, 'wrong'))->reason);

        $this->container()->instance(PasskeyGateway::class, $this->enablePasskeys(FailureReason::REPLAYED));

        self::assertSame(FailureReason::REPLAYED, $this->mfa()->verify(Callers::current(), Submission::assertion($key->id, ['id' => self::CREDENTIAL]))->reason);
        self::assertSame(1, $this->factorRun($key));
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAMatchedStepAfterALaterOneIsReplayed(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)))->isVerified());
        self::assertSame(FailureReason::REPLAYED, $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor, -1)))->reason);
    }

    /**
     * Counted so it cannot be used to guess for free.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnUnknownChallengeIsNotFoundAndCounted(): void
    {
        $user    = $this->signedInPerson();
        $factor  = $this->emailFactor($user);
        $another = $this->emailFactor($user, 'another@example.test');

        [$challenge, $code] = $this->sentCode($another);

        $this->forgetReports();

        $result = $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, $code));
        $event  = $this->failureReported();

        self::assertSame(FailureReason::NOT_FOUND, $result->reason);
        self::assertSame(1, $this->factorRun($factor));
        self::assertSame($factor->id, $event->factor?->id);
        self::assertSame($challenge, $event->challengeId);
    }

    /**
     * Nothing is checked or counted.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASubmissionOfTheWrongKindIsNotFound(): void
    {
        $this->enablePasskeys();

        $user  = $this->signedInPerson();
        $email = $this->emailFactor($user);
        $totp  = $this->totpFactor($user);
        $key   = $this->passkeyFactor($user);

        $submissions = [
            Submission::factor($email->id, '000000'),
            Submission::assertion($email->id, []),
            Submission::challenge($totp->id, 'any', '000000'),
            Submission::assertion($totp->id, []),
            Submission::factor($key->id, '000000'),
            Submission::challenge($key->id, 'any', '000000'),
        ];

        foreach ($submissions as $submission) {
            self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->verify(Callers::current(), $submission)->reason);
        }

        self::assertCount(6, $this->reported);
        self::assertContainsOnlyInstancesOf(VerificationFailed::class, $this->reported);
        self::assertSame($email->id, $this->reported[0]->factor?->id);
        self::assertSame('email', $this->reported[0]->type);
        self::assertSame(0, $this->factorRun($email) + $this->factorRun($totp) + $this->factorRun($key));
        self::assertSame(0, $this->identityRun($user));
        self::assertSame(0, $this->addressHits('127.0.0.1'));
    }

    /**
     * An unlisted credential is not found and a wrong one is an invalid code;
     * neither reaches a proof.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAPasskeysCeremonyChecksHoldUnderTheLock(): void
    {
        $gateway = $this->enablePasskeys();
        $user    = $this->signedInPerson();
        $factor  = $this->passkeyFactor($user);

        $gateway->registered = [];

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->verify(Callers::current(), Submission::assertion($factor->id, ['id' => self::CREDENTIAL]))->reason);
        self::assertSame(0, $this->factorRun($factor));

        $gateway->registered = [self::CREDENTIAL];
        $gateway->assertion  = new PasskeyAssertion('b3RoZXI', ObservedProperties::none());

        self::assertSame(FailureReason::INVALID_CODE, $this->mfa()->verify(Callers::current(), Submission::assertion($factor->id, ['id' => self::CREDENTIAL]))->reason);
        self::assertSame(1, $this->factorRun($factor));
        self::assertSame([], $this->furtherProofs($user));
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnUnavailableGatewayCountsNothing(): void
    {
        $gateway = $this->enablePasskeys();
        $user    = $this->signedInPerson();
        $factor  = $this->passkeyFactor($user);

        try {
            $binding = new ProofBinding('user', '1', self::APPLICATION, self::SESSION, Purpose::STEP_UP);

            (new UnavailablePasskeyGateway)->verifyAssertion($user, $binding, [self::CREDENTIAL], ['id' => self::CREDENTIAL], ClientContext::unknown());

            self::fail('The default gateway must refuse.');
        } catch (OperationRefusedException $exception) {
            $gateway->refusal = $exception;
        }

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->verify(Callers::current(), Submission::assertion($factor->id, ['id' => self::CREDENTIAL]))->reason);
        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->failureReported()->reason);
        self::assertSame(0, $this->factorRun($factor));
        self::assertSame(0, $this->identityRun($user));
    }

    /**
     * The gateway's answer is the one given; a refused challenge counts nowhere
     * and frees the address's slot.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAGatewaysRefusalIsAnswered(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);
        $until  = CarbonImmutable::now()->addMinute();

        $this->requestFrom('203.0.113.9');

        $refusing = new ScriptedChallengeGateway(static fn (): ChallengeOutcome => ChallengeOutcome::refused(FailureReason::LOCKED, 'The challenge is locked.', $until));

        $this->container()->instance(ChallengeGateway::class, $refusing);

        $result = $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, 'any', '000000'));

        self::assertSame(FailureReason::LOCKED, $result->reason);
        self::assertSame('The challenge is locked.', $result->detail);
        self::assertSame($until->getTimestamp(), $result->lockedUntil?->getTimestamp());
        self::assertSame(0, $this->addressHits('203.0.113.9'));

        $failing = new ScriptedChallengeGateway(static fn (): ChallengeOutcome => ChallengeOutcome::failed(FailureReason::EXPIRED, 'The challenge ended.'));

        $this->container()->instance(ChallengeGateway::class, $failing);

        self::assertSame(FailureReason::EXPIRED, $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, 'any', '000000'))->reason);
        self::assertSame(1, $this->addressHits('203.0.113.9'));
    }

    /**
     * Runs the change at the first statement under the identity's lock, as a
     * change made while the lock was awaited would land.
     *
     * @param  \Closure(): void  $change
     * @return void
     */
    private static function whenTheLockIsTaken(\Closure $change): void
    {
        $done = false;

        DB::listen(static function (QueryExecuted $query) use (&$done, $change): void {
            if ($done || !str_contains($query->sql, 'mfa_identity_states')) {
                return;
            }

            $done = true;

            $change();
        });
    }
}
