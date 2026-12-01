<?php

declare(strict_types = 1);

namespace Tests\Feature\Verification;

use Carbon\Carbon;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Mfa\Attempts\ChallengeCounters;
use SineMacula\Laravel\Mfa\Attempts\ChallengeOutcome;
use SineMacula\Laravel\Mfa\Codes\PackageChallengeGateway;
use SineMacula\Laravel\Mfa\Codes\SendResult;
use SineMacula\Laravel\Mfa\Context\CallerContext;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\EventContextResolver;
use SineMacula\Laravel\Mfa\Contracts\MfaEvent;
use SineMacula\Laravel\Mfa\Contracts\StepUp;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Events\CodeSent;
use SineMacula\Laravel\Mfa\Events\EventDispatcher;
use SineMacula\Laravel\Mfa\Events\FactorDisabled;
use SineMacula\Laravel\Mfa\Events\LockoutApplied;
use SineMacula\Laravel\Mfa\Events\RecoveryCodesLow;
use SineMacula\Laravel\Mfa\Events\RecoveryCodeUsed;
use SineMacula\Laravel\Mfa\Events\VerificationFailed;
use SineMacula\Laravel\Mfa\Events\VerificationPassed;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Exceptions\RefusedUnderLockException;
use SineMacula\Laravel\Mfa\Facades\Mfa;
use SineMacula\Laravel\Mfa\Models\Code;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\RecoveryCodes\RecoveryCodeService;
use SineMacula\Laravel\Mfa\Testing\AuthenticatorApp;
use SineMacula\Laravel\Mfa\Verification\ChallengeRequests;
use SineMacula\Laravel\Mfa\Verification\CheckOutcome;
use SineMacula\Laravel\Mfa\Verification\ProofAcceptance;
use SineMacula\Laravel\Mfa\Verification\Submission;
use SineMacula\Laravel\Mfa\Verification\SubmissionRoutes;
use SineMacula\Laravel\Mfa\Verification\VerificationResult;
use SineMacula\Laravel\Mfa\Verification\VerificationService;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Seams\RecordingEventContextResolver;
use Tests\Fixtures\Seams\RefusingCompletion;
use Tests\Fixtures\Verification\Concerns\ArrangesVerification;
use Tests\TestCase;

/**
 * Sign-in, step-up and recovery code events come in order once the change
 * commits, with the proof stored, and none after a rollback.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(VerificationService::class)]
#[CoversClass(ProofAcceptance::class)]
#[CoversClass(ChallengeRequests::class)]
#[CoversClass(EventDispatcher::class)]
#[CoversClass(SubmissionRoutes::class)]
#[CoversClass(CheckOutcome::class)]
#[CoversClass(VerificationResult::class)]
#[CoversClass(PasskeyAssertions::class)]
#[CoversClass(ChallengeOutcome::class)]
#[CoversClass(ChallengeCounters::class)]
#[CoversClass(PackageChallengeGateway::class)]
#[CoversClass(RecoveryCodeService::class)]
#[CoversClass(SendResult::class)]
#[CoversClass(RefusedUnderLockException::class)]
final class EventSequenceVerificationServiceTest extends TestCase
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
     * One code sent and one pass, naming the challenge, factor, type and
     * purpose.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASignInsEvents(): void
    {
        $user = $this->person();

        $this->pendingSession($user);
        $this->beginSignIn($user, self::PENDING);

        $factor = $this->emailFactor($user);

        [$challenge, $code] = $this->sentCode($factor);

        $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, $code));

        [$sent, $passed] = $this->reported;

        self::assertCount(2, $this->reported);
        self::assertInstanceOf(CodeSent::class, $sent);
        self::assertSame($challenge, $sent->challengeId);
        self::assertSame(Purpose::SIGN_IN, $sent->purpose);
        self::assertSame($factor->id, $sent->factor->id);
        self::assertSame(self::APPLICATION, $sent->context()['application']);
        self::assertInstanceOf(VerificationPassed::class, $passed);
        self::assertSame($challenge, $passed->challengeId);
        self::assertSame('email', $passed->type);
        self::assertSame($factor->id, $passed->factor?->id);
        self::assertSame(Purpose::SIGN_IN, $passed->purpose);
        self::assertSame(self::APPLICATION, $passed->context()['application']);
        self::assertNotSame(self::ADDRESS, $sent->factor->maskedDestination);
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAStepUpsListenerSeesTheProof(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);
        $seen   = null;

        Event::listen(VerificationPassed::class, static function () use (&$seen): void {
            $seen = count(Mfa::proofs(Callers::current()));
        });

        $this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)));

        self::assertSame(1, $seen);
        self::assertCount(1, $this->reported);
        self::assertInstanceOf(VerificationPassed::class, $this->reported[0]);
        self::assertSame(Purpose::STEP_UP, $this->reported[0]->purpose);
        self::assertNull($this->reported[0]->challengeId);
    }

    /**
     * The pass, then its use with the count left, then that the set is low.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testARecoveryCodesEventsComeInOrder(): void
    {
        config()->set('mfa.recovery_codes.low_count', 9);

        $user = $this->signedInPerson();

        $this->totpFactor($user);

        $code = $this->recoveryCode($user);

        $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code));

        self::assertCount(3, $this->reported);
        [$passed, $used, $low] = $this->reported;

        self::assertInstanceOf(VerificationPassed::class, $passed);
        self::assertSame('recovery_code', $passed->type);
        self::assertNull($passed->factor);
        self::assertInstanceOf(RecoveryCodeUsed::class, $used);
        self::assertSame(9, $used->remaining);
        self::assertSame(Purpose::STEP_UP, $used->purpose);
        self::assertSame(self::APPLICATION, $used->context()['application']);
        self::assertInstanceOf(RecoveryCodesLow::class, $low);
        self::assertSame(9, $low->remaining);
    }

    /**
     * A low count of zero never reports it.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASetAboveItsLowCountIsNotLow(): void
    {
        config()->set('mfa.recovery_codes.low_count', 8);

        $user = $this->signedInPerson();

        $this->totpFactor($user);

        $code = $this->recoveryCode($user);

        $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code));

        self::assertCount(2, $this->reported);
    }

    /**
     * Only the failure is reported.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNothingIsDispatchedAfterARollback(): void
    {
        $user = $this->signedInPerson();

        $this->totpFactor($user);

        $code = $this->recoveryCode($user);

        $this->container()->instance(StepUp::class, new RefusingCompletion(new OperationRefusedException(FailureReason::NOT_ACCEPTED, 'Refused.')));

        $this->mfa()->verify(Callers::current(), Submission::recoveryCode($code));

        self::assertCount(1, $this->reported);
        self::assertInstanceOf(VerificationFailed::class, $this->reported[0]);
        self::assertSame('recovery_code', $this->reported[0]->type);
        self::assertSame(10, $this->mfa()->recoveryCodeStatus(Callers::current())?->remaining);
    }

    /**
     * Every event also implements the catalogue's contract.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFailureNamesItsChallenge(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);

        [$challenge] = $this->sentCode($factor);

        $this->forgetReports();

        $this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, 'wrong'));

        $event = $this->failureReported();

        self::assertSame($challenge, $event->challengeId);
        self::assertSame('email', $event->type);
        self::assertSame($factor->id, $event->factor?->id);
        self::assertSame(self::APPLICATION, $event->context()['application']);
        self::assertSame(Purpose::STEP_UP, $event->purpose);
        self::assertContainsOnlyInstancesOf(MfaEvent::class, $this->reported);
    }

    /**
     * Each names the step-up, the application and the caller's client, and no
     * sign-in.
     *
     * @return void
     */
    public function testAStepUpsLockoutAndDisablingNameTheAttempt(): void
    {
        config()->set('mfa.attempts.factor_limit', 2);
        config()->set('mfa.attempts.failure_ceiling', 3);
        config()->set('mfa.attempts.lockout_seconds', 60);

        $this->container()->instance(EventContextResolver::class, new RecordingEventContextResolver);

        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);
        $caller = CallerContext::forIdentity($user, self::APPLICATION, new ClientContext('203.0.113.7', 'Agent/2.0'));

        $this->mfa()->verify($caller, Submission::factor($factor->id, '000000'));
        $this->mfa()->verify($caller, Submission::factor($factor->id, '000000'));

        Carbon::setTestNow('2026-11-01 12:01:01');

        $this->mfa()->verify($caller, Submission::factor($factor->id, '000000'));

        $events = array_values(array_filter($this->reported, static fn (MfaEvent $event): bool => $event instanceof LockoutApplied || $event instanceof FactorDisabled));

        self::assertCount(2, $events);
        [$lockout, $disabled] = $events;

        self::assertInstanceOf(LockoutApplied::class, $lockout);
        self::assertInstanceOf(FactorDisabled::class, $disabled);

        foreach ([$lockout, $disabled] as $event) {
            self::assertSame($factor->id, $event->factor?->id);
            self::assertSame(Purpose::STEP_UP, $event->purpose);
            self::assertSame(self::APPLICATION, $event->context()['application']);
            self::assertSame('203.0.113.7', $event->context()['ip']);
            self::assertSame('Agent/2.0', $event->context()['user_agent']);
            self::assertNull($event->context()['session_id']);
        }

        self::assertSame([self::SESSION], array_values(array_unique(RecordingEventContextResolver::signInsOf($this->reported, VerificationFailed::class))));
    }

    /**
     * The delivered code stays delivered, and it is not answered as a refused
     * send.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAListenersRefusalOfASentCodePropagates(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);

        Event::listen(CodeSent::class, static function (): void {
            throw new OperationRefusedException(FailureReason::NOT_FRESH, 'A listener refused.');
        });

        try {
            $this->mfa()->sendCode(Callers::current(), $factor->id);

            self::fail('The listener\'s refusal must propagate.');
        } catch (OperationRefusedException $exception) {
            self::assertSame('A listener refused.', $exception->getMessage());
        }

        self::assertSame(1, Code::query()->count());
        self::assertNotNull($this->mailbox->lastCodeTo(self::ADDRESS));
    }

    /**
     * On the pass and the proof.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAPasskeysChallengeIsReported(): void
    {
        $this->enablePasskeys();

        $user = $this->signedInPerson();
        $key  = $this->passkeyFactor($user);

        $result = $this->mfa()->verify(Callers::current(), Submission::assertion($key->id, ['id' => self::CREDENTIAL]));

        self::assertSame('passkey-challenge', $result->proof?->challengeId);
        self::assertInstanceOf(VerificationPassed::class, $this->reported[0]);
        self::assertSame('passkey-challenge', $this->reported[0]->challengeId);
        self::assertSame('passkey', $this->reported[0]->type);
    }
}
