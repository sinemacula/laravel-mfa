<?php

declare(strict_types = 1);

namespace Tests\Feature\Verification;

use Carbon\Carbon;
use Carbon\CarbonImmutable;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Mfa\Attempts\ChallengeCounters;
use SineMacula\Laravel\Mfa\Contracts\ChallengeGateway;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Database\TableNames;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Events\CodeSent;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Verification\ChallengeRequests;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Seams\CountingChallengeGateway;
use Tests\Fixtures\Verification\Concerns\ArrangesVerification;
use Tests\TestCase;

/**
 * A code is sent only when the counters admit the factor under the identity's
 * lock, whatever the bound gateway checks itself.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ChallengeRequests::class)]
#[CoversClass(ChallengeCounters::class)]
final class ChallengeRequestsUnderLockTest extends TestCase
{
    use ArrangesVerification;

    /** @var \Tests\Fixtures\Seams\CountingChallengeGateway The bound gateway, which admits anything. */
    private CountingChallengeGateway $gateway;

    /**
     * With a gateway that checks no admission of its own.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->arrangeVerification();

        $this->gateway = new CountingChallengeGateway;

        $this->container()->instance(ChallengeGateway::class, $this->gateway);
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
     * The gateway is never asked to send it a code.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testALockedFactorIsSentNothing(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user, attributes: ['locked_until' => CarbonImmutable::now()->addMinutes(15)]);

        $result = $this->mfa()->sendCode(Callers::current(), $factor->id);

        self::assertSame(FailureReason::LOCKED, $result->reason);
        self::assertSame(0, $this->gateway->sends);
    }

    /**
     * Once for every send, with the gateway's challenge id.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testACodeTheGatewaySendsIsReported(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);

        self::assertSame('counted-challenge-1', $this->mfa()->sendCode(Callers::current(), $factor->id)->challengeId);

        Carbon::setTestNow('2026-11-01 12:01:01');

        self::assertSame('counted-challenge-2', $this->mfa()->sendCode(Callers::current(), $factor->id)->challengeId);
        self::assertCount(2, $this->reported);

        foreach ($this->reported as $index => $sent) {
            self::assertInstanceOf(CodeSent::class, $sent);
            self::assertSame('counted-challenge-' . ($index + 1), $sent->challengeId);
            self::assertSame(Purpose::STEP_UP, $sent->purpose);
            self::assertSame($factor->id, $sent->factor->id);
            self::assertNotNull($sent->factor->maskedDestination);
            self::assertNotSame(self::ADDRESS, $sent->factor->maskedDestination);
        }
    }

    /**
     * A factor removed before the identity's lock is held is sent nothing.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAFactorGoneUnderTheLockIsSentNothing(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->emailFactor($user);
        $states = TableNames::of(TableNames::IDENTITY_STATES);
        $locked = false;

        Event::listen(QueryExecuted::class, static function (QueryExecuted $query) use ($factor, $states, &$locked): void {
            if ($locked || !str_starts_with(strtolower($query->sql), 'insert') || !str_contains($query->sql, $states)) {
                return;
            }

            $locked = true;

            Factor::query()->whereKey($factor->id)->delete();
        });

        $result = $this->mfa()->sendCode(Callers::current(), $factor->id);

        self::assertTrue($locked, 'The identity\'s lock was expected to be taken.');
        self::assertSame(FailureReason::NOT_FOUND, $result->reason);
        self::assertSame(0, $this->gateway->sends);
    }

    /**
     * As a refused send, with no code sent.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public function testAGatewaysRefusalUnderTheLockIsARefusedSend(): void
    {
        $user    = $this->signedInPerson();
        $factor  = $this->emailFactor($user);
        $gateway = \Mockery::mock(ChallengeGateway::class);

        $gateway->shouldReceive('send')->once()->andThrow(new OperationRefusedException(FailureReason::NOT_ACCEPTED, 'The gateway refused.'));

        $this->container()->instance(ChallengeGateway::class, $gateway);

        Event::fake([CodeSent::class]);

        $result = $this->mfa()->sendCode(Callers::current(), $factor->id);

        self::assertFalse($result->wasSent());
        self::assertSame(FailureReason::NOT_ACCEPTED, $result->reason);
        Event::assertNotDispatched(CodeSent::class);
    }

    /**
     * No request or guard is read under the lock, so a guard signing in someone
     * else meanwhile changes nothing.
     *
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testTheGuardChangingUnderTheLockChangesNoCaller(): void
    {
        $active   = new NonEloquentIdentity('plain-1');
        $inactive = new NonEloquentIdentity('plain-1', active: false);
        $owner    = ProofOwner::of($active);
        $factor   = Factor::query()->create([
            'authenticatable_type' => $owner->type,
            'authenticatable_id'   => $owner->key,
            'type'                 => 'email',
            'destination'          => self::ADDRESS,
            'status'               => 'confirmed',
            'confirmed_at'         => CarbonImmutable::now(),
        ]);

        $this->actingAs($active);

        $this->container()->make(ProofStore::class)->begin($active, self::APPLICATION, self::SESSION);

        $states = TableNames::of(TableNames::IDENTITY_STATES);
        $locked = false;

        Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($inactive, $states, &$locked): void {
            if ($locked || !str_starts_with(strtolower($query->sql), 'insert') || !str_contains($query->sql, $states)) {
                return;
            }

            $locked = true;

            $this->actingAs($inactive);
        });

        $result = $this->mfa()->sendCode(Callers::current(), $factor->id);

        self::assertTrue($locked, 'The identity\'s lock was expected to be taken.');
        self::assertTrue($result->wasSent());
        self::assertSame(1, $this->gateway->sends);
    }
}
