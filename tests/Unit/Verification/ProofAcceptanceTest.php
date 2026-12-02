<?php

declare(strict_types = 1);

namespace Tests\Unit\Verification;

use Carbon\Carbon;
use Carbon\CarbonImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Mfa\Assurance\Authenticator;
use SineMacula\Laravel\Mfa\Assurance\Channel;
use SineMacula\Laravel\Mfa\Assurance\Evaluation;
use SineMacula\Laravel\Mfa\Context\Caller;
use SineMacula\Laravel\Mfa\Context\PendingContext;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Contracts\RequirementCheck;
use SineMacula\Laravel\Mfa\Enums\AssuranceLevel;
use SineMacula\Laravel\Mfa\Enums\ChannelKind;
use SineMacula\Laravel\Mfa\Enums\PendingAction;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Proofs\Proof;
use SineMacula\Laravel\Mfa\Requirements\Requirement;
use SineMacula\Laravel\Mfa\Verification\ProofAcceptance;
use SineMacula\Laravel\Mfa\Verification\VerificationResult;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Requirements\SignInProofs;
use Tests\TestCase;

/**
 * Freshness is judged on the first factor with the new proof alone, by when the
 * evidence was made, so another held proof cannot make a weaker one look fresh.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ProofAcceptance::class)]
#[CoversClass(VerificationResult::class)]
final class ProofAcceptanceTest extends TestCase
{
    /** @var string The pending session the proofs are made in. */
    private const string SESSION = 'pending-1';

    /** @var \Tests\Fixtures\Identities\TestUser The identity signing in. */
    private TestUser $user;

    /** @var \Tests\Fixtures\Requirements\SignInProofs The proofs of the pending session. */
    private SignInProofs $proofs;

    /**
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        Carbon::setTestNow('2026-11-01 12:00:00');

        $this->user   = TestUser::query()->create(['email' => 'ada@example.test', 'mfa_enabled' => true]);
        $this->proofs = SignInProofs::of($this->user)->inSession(self::SESSION);
    }

    /**
     * @return void
     */
    public function testAProofCompletingTheCombinationRefreshesMultifactor(): void
    {
        self::assertTrue($this->accept($this->proofs->password(1000), $this->proofs->totp())->refreshesMultifactor);
    }

    /**
     * Though the session is multifactor.
     *
     * @return void
     */
    public function testAWeakerProofAfterAMultifactorFirstFactorRefreshesNothing(): void
    {
        $result = $this->accept($this->proofs->passkey(true, 1000), $this->proofs->email());

        self::assertTrue($result->evaluation?->multifactor);
        self::assertFalse($result->refreshesMultifactor);
    }

    /**
     * @return void
     */
    public function testAMultifactorProofRefreshesMultifactorAfterAMultifactorFirstFactor(): void
    {
        self::assertTrue($this->accept($this->proofs->passkey(true, 1000), $this->proofs->passkeyFactor(true))->refreshesMultifactor);
    }

    /**
     * Though the session is multifactor with it.
     *
     * @return void
     */
    public function testAnotherProofOfTheSessionMakesNoneFresh(): void
    {
        $result = $this->accept($this->proofs->password(1000), $this->proofs->email(), $this->proofs->totp(500));

        self::assertTrue($result->evaluation?->multifactor);
        self::assertFalse($result->refreshesMultifactor);
    }

    /**
     * Proofs at the same instant share their evidence's time; a different
     * instant in the same second does not.
     *
     * @return void
     */
    public function testOnlyTheSameInstantCountsAsTheProofsOwn(): void
    {
        self::assertTrue($this->accept($this->proofs->passkey(true), $this->proofs->email())->refreshesMultifactor);

        Carbon::setTestNow('2026-11-01 12:00:00.200000');

        $firstFactor = $this->proofs->passkey(true);

        Carbon::setTestNow('2026-11-01 12:00:00.700000');

        self::assertFalse($this->accept($firstFactor, $this->proofs->email())->refreshesMultifactor);
    }

    /**
     * @return void
     */
    public function testACheckThatDoesNotSayWhenRefreshesNothing(): void
    {
        $this->container()->instance(RequirementCheck::class, new class implements RequirementCheck {
            /**
             * Answer multifactor, without saying when.
             *
             * @param  \SineMacula\Laravel\Mfa\Requirements\Requirement  $requirement
             * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  ...$proofs
             * @return \SineMacula\Laravel\Mfa\Assurance\Evaluation
             */
            #[\Override]
            public function check(Requirement $requirement, Proof ...$proofs): Evaluation
            {
                return new Evaluation(true, true, AssuranceLevel::AAL2, false, false, ['mfa'], [], []);
            }
        });

        self::assertFalse($this->accept($this->proofs->password(1000), $this->proofs->totp())->refreshesMultifactor);
    }

    /**
     * An active sign-in holding no first factor has none to pair it with.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testAProofWithoutAFirstFactorIsRefused(): void
    {
        $this->container()->make(ProofStore::class)->begin($this->user, SignInProofs::APPLICATION, SignInProofs::SESSION);

        $this->expectException(OperationRefusedException::class);
        $this->expectExceptionMessage('The proof is not accepted after the session\'s first factor.');

        $this->container()->make(ProofAcceptance::class)->evaluate(new Caller($this->user, null, SignInProofs::APPLICATION), SignInProofs::of($this->user)->totp(), [], 'totp');
    }

    /**
     * The proof's own values, then the driver's, each once and without `mfa`.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testTheAmrIsTheProofsAndTheDriversWithoutMfa(): void
    {
        $proof = $this->proofs->passkeyFactor(true);
        $own   = Authenticator::of($proof)->amr;

        self::assertGreaterThan(1, count($own));

        $result = $this->container()->make(ProofAcceptance::class)->evaluate($this->pendingCaller($this->proofs->password()), $proof, ['mfa', $own[0], 'otp'], 'passkey');

        self::assertSame([...$own, 'otp'], $result->amr);
    }

    /**
     * Handed to the step-up and judged with every proof the session holds.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testAnEnrolmentAcceptedAfterTheFirstFactorStepsTheSessionUp(): void
    {
        $active = SignInProofs::of($this->user);
        $held   = [$active->password(60), $active->totp(30)];
        $proof  = $active->email();

        $this->activeSessionHolding(...$held);

        $proofs = $this->container()->make(ProofAcceptance::class)->enrolled(new Caller($this->user, null, SignInProofs::APPLICATION), $proof, [], 'email');

        self::assertSame(self::arrays([...$held, $proof]), self::arrays($proofs));
        self::assertSame(self::arrays([...$held, $proof]), $this->stored());
    }

    /**
     * Neither handed over nor judged, while the session's own proofs are.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testAnEnrolmentTheFirstFactorDoesNotAcceptProvesNothing(): void
    {
        $active = SignInProofs::of($this->user);
        $held   = [$active->firstFactorOn(new Channel(ChannelKind::EMAIL, 'person@example.com'), 60), $active->totp(30)];

        $this->activeSessionHolding(...$held);

        $proofs = $this->container()->make(ProofAcceptance::class)->enrolled(new Caller($this->user, null, SignInProofs::APPLICATION), $active->email(), [], 'email');

        self::assertSame(self::arrays($held), self::arrays($proofs));
        self::assertSame(self::arrays($held), $this->stored());
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  ...$proofs
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function activeSessionHolding(Proof ...$proofs): void
    {
        $store = $this->container()->make(ProofStore::class);

        $store->begin($this->user, SignInProofs::APPLICATION, SignInProofs::SESSION);

        foreach ($proofs as $proof) {
            $store->record($this->user, $proof);
        }
    }

    /**
     * @return list<array<string, mixed>>
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function stored(): array
    {
        return self::arrays($this->container()->make(ProofStore::class)->proofs($this->user, SignInProofs::APPLICATION, SignInProofs::SESSION));
    }

    /**
     * @param  list<\SineMacula\Laravel\Mfa\Proofs\Proof>  $proofs
     * @return list<array<string, mixed>>
     */
    private static function arrays(array $proofs): array
    {
        return array_map(static fn (Proof $proof): array => $proof->toArray(), $proofs);
    }

    /**
     * In a pending session begun with the first factor and holding the other
     * proofs.
     *
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $firstFactor
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $proof
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  ...$held
     * @return \SineMacula\Laravel\Mfa\Verification\VerificationResult
     */
    private function accept(Proof $firstFactor, Proof $proof, Proof ...$held): VerificationResult
    {
        return $this->container()->make(ProofAcceptance::class)->evaluate($this->pendingCaller($firstFactor, ...$held), $proof, [], 'test');
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $firstFactor
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  ...$held
     * @return \SineMacula\Laravel\Mfa\Context\Caller
     */
    private function pendingCaller(Proof $firstFactor, Proof ...$held): Caller
    {
        $pending = new PendingContext(
            identity   : $this->user,
            application: SignInProofs::APPLICATION,
            sessionId  : self::SESSION,
            firstFactor: $firstFactor,
            requirement: Requirement::none()->withAdditionalVerification(),
            actions    : [PendingAction::VERIFY],
            expiresAt  : CarbonImmutable::now()->addMinutes(10),
            proofs     : array_values($held),
        );

        return new Caller($this->user, $pending, $pending->application);
    }
}
