<?php

declare(strict_types = 1);

namespace Tests\Feature\Verification;

use Carbon\Carbon;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Contracts\CombinationPolicy;
use SineMacula\Laravel\Mfa\Contracts\FactorChangeGate;
use SineMacula\Laravel\Mfa\Contracts\FreshnessGate;
use SineMacula\Laravel\Mfa\Contracts\MfaEvent;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Contracts\SubjectTypeResolver;
use SineMacula\Laravel\Mfa\Database\StorageConnection;
use SineMacula\Laravel\Mfa\Enums\FactorChange;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\PendingAction;
use SineMacula\Laravel\Mfa\Enums\RequirementPart;
use SineMacula\Laravel\Mfa\Events\RecoveryCodesGenerated;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Models\RecoveryCode;
use SineMacula\Laravel\Mfa\Proofs\VerificationGeneration;
use SineMacula\Laravel\Mfa\RecoveryCodes\RecoveryCodeGeneration;
use SineMacula\Laravel\Mfa\RecoveryCodes\RecoveryCodeIssuance;
use SineMacula\Laravel\Mfa\RecoveryCodes\RecoveryCodeService;
use SineMacula\Laravel\Mfa\Requirements\Requirement;
use SineMacula\Laravel\Mfa\Testing\AuthenticatorApp;
use SineMacula\Laravel\Mfa\Verification\Submission;
use Tests\Fixtures\Assurance\RefusingCombinationPolicy;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Requirements\FreshOnceGate;
use Tests\Fixtures\Requirements\RefusingFreshnessGate;
use Tests\Fixtures\Requirements\ReplacingFactorChangeGate;
use Tests\Fixtures\Requirements\ScriptedFactorChangeGate;
use Tests\Fixtures\Requirements\SignInProofs;
use Tests\Fixtures\Seams\InterruptingProofStore;
use Tests\Fixtures\Verification\Concerns\ArrangesVerification;
use Tests\TestCase;

/**
 * Issuing a recovery code set needs a session fresh enough for the operation
 * and at the issuing level, checked before drawing and under the lock.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RecoveryCodeIssuance::class)]
#[CoversClass(RecoveryCodeGeneration::class)]
#[CoversClass(RecoveryCodeService::class)]
final class RecoveryCodeIssuanceTest extends TestCase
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

        \Mockery::close();

        parent::tearDown();
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFreshSessionAtTheLevelIsIssuedASet(): void
    {
        $user = $this->steppedUpPerson();

        $generation = $this->mfa()->generateRecoveryCodes(Callers::current());

        self::assertTrue($generation->wasGenerated());
        self::assertNull($generation->reason);
        self::assertCount(10, $generation->codes);
        self::assertSame(10, RecoveryCode::query()->whereNull('replaced_at')->count());
        self::assertTrue($user->isMfaEnabled());
        self::assertCount(1, array_filter($this->reported, static fn (MfaEvent $event): bool => $event instanceof RecoveryCodesGenerated));
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASetIsHashedBeforeTheLockIsTaken(): void
    {
        $this->steppedUpPerson();

        $hasher = \Mockery::mock(Hasher::class);
        $hashed = [];

        $hasher->shouldReceive('make')->andReturnUsing(static function (string $code) use (&$hashed): string {
            $hashed[] = DB::connection(StorageConnection::name())->transactionLevel();

            return 'hashed:' . $code;
        });

        $this->container()->instance(Hasher::class, $hasher);

        self::assertTrue($this->mfa()->generateRecoveryCodes(Callers::current())->wasGenerated());
        self::assertSame(array_fill(0, 10, 0), $hashed);
    }

    /**
     * Nothing is drawn or replaced.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASessionNotFreshIsRefused(): void
    {
        $user = $this->steppedUpPerson();

        $this->recoveryCode($user);

        Carbon::setTestNow(now()->addHour());

        $this->assertRefused();
    }

    /**
     * With the same reason.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASessionBelowTheLevelIsRefused(): void
    {
        $user = $this->steppedUpPerson(['recovery_codes' => ['enabled' => true, 'level' => 'aal3']]);

        $this->recoveryCode($user);

        $this->assertRefused();
    }

    /**
     * The level is the application's.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testALowerLevelIsMetByLess(): void
    {
        $this->enableApplication([
            'recovery_codes' => ['enabled' => true, 'level' => 'aal1'],
            'freshness'      => ['mfa.generate_recovery_codes' => ['additional_verification' => ['max_age' => 600]]],
        ]);

        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);

        [$challenge, $code] = $this->sentCode($factor);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, $code))->isVerified());
        self::assertCount(10, $this->mfa()->generateRecoveryCodes(Callers::current())->codes);
    }

    /**
     * An email code is accepted without reaching it, so it is refused even when
     * fresh.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnEmailStepUpDoesNotReachTheDefaultLevel(): void
    {
        $this->enableApplication(['freshness' => ['mfa.generate_recovery_codes' => ['additional_verification' => ['max_age' => 600]]]]);

        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);

        [$challenge, $code] = $this->sentCode($factor);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::challenge($factor->id, $challenge, $code))->isVerified());

        $this->assertRefused();
    }

    /**
     * Even one that allows every action.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAPendingSessionIsServedNothing(): void
    {
        $user = $this->steppedUpPerson();

        $this->pendingSession($user, Requirement::none(), [PendingAction::LIST_FACTORS, PendingAction::SEND_CODE, PendingAction::VERIFY]);

        self::assertSame(FailureReason::ACTION_NOT_ALLOWED, $this->mfa()->generateRecoveryCodes(Callers::current())->reason);
        self::assertSame(0, RecoveryCode::query()->count());
    }

    /**
     * Nobody at all is refused as not found.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testNoSignInIsRefused(): void
    {
        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->generateRecoveryCodes(Callers::current())->reason);

        $user = $this->person();

        $this->totpFactor($user);
        $this->actingAs($user);

        $this->assertRefused();
    }

    /**
     * Before the lock the bound factor change gate is never asked.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testFreshnessIsJudgedUnderTheLockOnly(): void
    {
        $this->steppedUpPerson();

        $gate = new FreshOnceGate;

        $this->container()->instance(FreshnessGate::class, $gate);

        self::assertTrue($this->mfa()->generateRecoveryCodes(Callers::current())->wasGenerated());
        self::assertSame(1, $gate->reads);
    }

    /**
     * Refused with the gate's reason.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testABoundGatesRefusalKeepsTheOldSet(): void
    {
        $user = $this->steppedUpPerson();
        $old  = $this->recoveryCode($user);
        $gate = new ScriptedFactorChangeGate(refusal: new OperationRefusedException(FailureReason::NOT_FRESH, 'The layer says no.'));

        $this->container()->instance(FactorChangeGate::class, $gate);

        $this->assertRefused();

        self::assertCount(1, $gate->requests);
        self::assertSame(FactorChange::GENERATE_RECOVERY_CODES, $gate->requests[0]->change);
        self::assertNull($gate->requests[0]->factorId);
        self::assertGreaterThan(0, $gate->levels[0]);
        self::assertSame(10, RecoveryCode::query()->whereNull('replaced_at')->count());

        $this->container()->forgetInstance(FactorChangeGate::class);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::recoveryCode($old))->isVerified());
    }

    /**
     * With the requirement the application configures for the operation.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testABoundGateIsHandedTheSignInAndTheConfiguredRequirement(): void
    {
        $user = $this->steppedUpPerson();
        $gate = new ScriptedFactorChangeGate;

        config()->set('mfa.applications.' . self::APPLICATION . '.freshness', ['mfa.generate_recovery_codes' => 120]);

        $this->container()->instance(FactorChangeGate::class, $gate);

        self::assertTrue($this->mfa()->generateRecoveryCodes(Callers::current())->wasGenerated());
        self::assertSame($this->container()->make(ProofStore::class)->currentSession($user, self::APPLICATION), $gate->requests[0]->session);
        self::assertSame(self::APPLICATION, $gate->requests[0]->application);
        self::assertSame(120, $gate->requests[0]->requirement?->maxAge(RequirementPart::ADDITIONAL_VERIFICATION));
    }

    /**
     * Whatever the gate says of it.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASignInThatChangesIsRefused(): void
    {
        $this->steppedUpPerson();

        $this->container()->instance(ProofStore::class, new InterruptingProofStore($this->container()->make(ProofStore::class)));
        $this->container()->instance(FreshnessGate::class, new RefusingFreshnessGate(0));

        $this->assertRefused();
    }

    /**
     * The level is read for the sign-in the codes were asked on, not the one
     * that replaced it.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testASignInReplacedAfterItIsCheckedLendsItsSuccessorsLevelToNothing(): void
    {
        $user = $this->steppedUpPerson();

        $this->container()->instance(FactorChangeGate::class, new ReplacingFactorChangeGate(fn () => $this->replaceSignIn($user)));

        $this->assertRefused();
    }

    /**
     * Each leaves the old set in place.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testThePackagesOwnReasonsAreAnswers(): void
    {
        $user = $this->steppedUpPerson();

        config()->set('mfa.applications.' . self::APPLICATION . '.recovery_codes.enabled', false);

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->mfa()->generateRecoveryCodes(Callers::current())->reason);

        config()->set('mfa.applications.' . self::APPLICATION . '.recovery_codes.enabled', true);

        Factor::query()->update(['status' => 'pending']);

        self::assertSame(FailureReason::NO_FACTOR, $this->mfa()->generateRecoveryCodes(Callers::current())->reason);
        self::assertSame(0, RecoveryCode::query()->count());
        self::assertTrue($user->exists);
    }

    /**
     * Nothing is stored.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnInactivePersonIsRefused(): void
    {
        $identity = new NonEloquentIdentity('inactive', mfaEnabled: true, active: false);

        $this->actingAs($identity);

        $this->container()->make(ProofStore::class)->begin($identity, self::APPLICATION, self::SESSION);

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->mfa()->generateRecoveryCodes(Callers::current())->reason);
        self::assertSame(0, RecoveryCode::query()->count());
    }

    /**
     * A person it says is not one is served nothing; a resolver that throws is
     * not read as a refusal.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheSubjectTypeResolverDecidesOrPropagates(): void
    {
        $this->steppedUpPerson();

        $resolver = \Mockery::mock(SubjectTypeResolver::class);

        $resolver->shouldReceive('isPerson')->once()->andReturnFalse();
        $resolver->shouldReceive('isPerson')->once()->andThrow(new OperationRefusedException(FailureReason::NOT_ACCEPTED, 'The resolver refused.'));

        $this->container()->instance(SubjectTypeResolver::class, $resolver);

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->generateRecoveryCodes(Callers::current())->reason);

        try {
            $this->mfa()->generateRecoveryCodes(Callers::current());

            self::fail('The resolver\'s refusal must propagate.');
        } catch (OperationRefusedException $exception) {
            self::assertFalse($exception->byPackage);
        }

        self::assertSame(0, RecoveryCode::query()->count());
    }

    /**
     * Asked by the default factor change gate under the lock; the old set stays
     * intact and working.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFreshnessGatesOwnRefusalPropagatesAndRollsBack(): void
    {
        $user = $this->steppedUpPerson();
        $old  = $this->recoveryCode($user);

        $this->container()->instance(FreshnessGate::class, new RefusingFreshnessGate(1));

        $this->assertPropagates();

        $this->container()->forgetInstance(FreshnessGate::class);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::recoveryCode($old))->isVerified());
    }

    /**
     * At every call, before the lock and under it.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testACombinationPolicysOwnRefusalPropagatesAndRollsBack(): void
    {
        $user = $this->steppedUpPerson();

        $this->recoveryCode($user);

        $real   = $this->container()->make(CombinationPolicy::class);
        $policy = new RefusingCombinationPolicy($real, 0);

        $this->container()->instance(CombinationPolicy::class, $policy);

        self::assertTrue($this->mfa()->generateRecoveryCodes(Callers::current())->wasGenerated());

        $calls = $policy->calls;

        self::assertGreaterThan(1, $calls);

        for ($call = 1; $call <= $calls; $call++) {
            $this->container()->instance(CombinationPolicy::class, new RefusingCombinationPolicy($real, $call));

            $this->assertPropagates();
        }
    }

    /**
     * A refusal marked as the package's own, and one not.
     *
     * @return iterable<string, array{\SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException}>
     */
    public static function listenerRefusals(): iterable
    {
        yield 'marked' => [OperationRefusedException::byPackage(FailureReason::NOT_ACCEPTED, 'A listener refused.')];
        yield 'unmarked' => [new OperationRefusedException(FailureReason::NOT_ACCEPTED, 'A listener refused.')];
    }

    /**
     * Whichever refusal it throws, it propagates with the set stored.
     *
     * @param  \SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException  $refusal
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('listenerRefusals')]
    public function testAListenersRefusalIsNeverAReasonForACommittedSet(OperationRefusedException $refusal): void
    {
        $this->steppedUpPerson();

        Event::listen(RecoveryCodesGenerated::class, static function () use ($refusal): void {
            throw $refusal;
        });

        try {
            $this->mfa()->generateRecoveryCodes(Callers::current());

            self::fail('The listener\'s refusal must propagate.');
        } catch (OperationRefusedException $exception) {
            self::assertSame($refusal, $exception);
        }

        self::assertSame(10, RecoveryCode::query()->whereNull('replaced_at')->count());
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAnOuterTransactionDefersTheEventToItsCommit(): void
    {
        $this->steppedUpPerson();
        $this->forgetReports();

        $connection = DB::connection((new Factor)->getConnectionName());

        $generation = $connection->transaction(function (): RecoveryCodeGeneration {
            $generation = $this->mfa()->generateRecoveryCodes(Callers::current());

            self::assertSame([], $this->reported);

            return $generation;
        });

        self::assertTrue($generation->wasGenerated());
        self::assertCount(1, array_filter($this->reported, static fn (MfaEvent $event): bool => $event instanceof RecoveryCodesGenerated));
    }

    /**
     * Stepped up on the application configured for the operation.
     *
     * @param  array<string, mixed>  $settings
     * @return \Tests\Fixtures\Identities\TestUser
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    private function steppedUpPerson(array $settings = []): TestUser
    {
        $this->enableApplication([
            'freshness' => ['mfa.generate_recovery_codes' => ['additional_verification' => ['max_age' => 600]]],
            ...$settings,
        ]);

        $user   = $this->signedInPerson();
        $factor = $this->totpFactor($user);

        self::assertTrue($this->mfa()->verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)))->isVerified());

        return $user;
    }

    /**
     * As signing in again elsewhere would, with a password and an authenticator
     * app.
     *
     * @param  \Tests\Fixtures\Identities\TestUser  $user
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function replaceSignIn(TestUser $user): void
    {
        $store  = $this->container()->make(ProofStore::class);
        $signIn = SignInProofs::of($user)->inSession('sign-in-b')->underGeneration(VerificationGeneration::current($user));

        $store->begin($user, self::APPLICATION, 'sign-in-b');
        $store->record($user, $signIn->password(60));
        $store->record($user, $signIn->totp(30));
    }

    /**
     * Refused as not fresh, leaving what was there.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    private function assertRefused(): void
    {
        $before     = RecoveryCode::query()->whereNull('replaced_at')->count();
        $generation = $this->mfa()->generateRecoveryCodes(Callers::current());

        self::assertFalse($generation->wasGenerated());
        self::assertSame(FailureReason::NOT_FRESH, $generation->reason);
        self::assertSame([], $generation->codes);
        self::assertSame($before, RecoveryCode::query()->whereNull('replaced_at')->count());
    }

    /**
     * Throws a seam's unmarked refusal, leaving what was there.
     *
     * @return void
     *
     * @throws \Throwable
     */
    private function assertPropagates(): void
    {
        $generation = RecoveryCode::query()->whereNull('replaced_at')->max('generation');

        try {
            $this->mfa()->generateRecoveryCodes(Callers::current());

            self::fail('A seam\'s refusal must propagate.');
        } catch (OperationRefusedException $exception) {
            self::assertFalse($exception->byPackage);
        }

        self::assertSame($generation, RecoveryCode::query()->whereNull('replaced_at')->max('generation'));
    }
}
