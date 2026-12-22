<?php

declare(strict_types = 1);

namespace Tests\Unit\Lifecycle;

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Lifecycle\FactorCoverage;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Models\PasskeyAssociation;
use Tests\Fixtures\Factors\FactorSets;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Passkeys\Concerns\ArrangesPasskeys;
use Tests\TestCase;

/**
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(FactorCoverage::class)]
final class FactorCoverageTest extends TestCase
{
    use ArrangesPasskeys;

    /** @var string A second application. */
    private const string ADMIN = 'admin';

    /**
     * Rows of `[types the first application enables, types the second enables,
     * types of the factors left, whether the TOTP factor may be removed]`.
     *
     * @return iterable<string, array{0: list<string>, 1: list<string>, 2: list<string>, 3: bool}>
     */
    public static function provideRemainingFactors(): iterable
    {
        yield 'one factor covers both' => [['totp', 'sms'], ['totp', 'sms'], ['sms'], true];

        yield 'each is covered by a different factor' => [['totp', 'sms'], ['totp', 'email'], ['email', 'sms'], true];

        yield 'the first is left uncovered' => [['totp'], ['totp', 'sms'], ['sms'], false];

        yield 'the second is left uncovered' => [['totp', 'sms'], ['totp'], ['sms'], false];

        yield 'the uncovered application never accepted the factor' => [['totp', 'sms'], ['email'], ['sms'], true];

        yield 'no application accepts the factor' => [['email'], ['email'], ['sms'], true];

        yield 'no confirmed factor is left' => [['email'], ['email'], [], false];
    }

    /**
     * @param  list<string>  $first
     * @param  list<string>  $second
     * @param  list<string>  $left
     * @param  bool  $allowed
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    #[DataProvider('provideRemainingFactors')]
    public function testEveryRequiringApplicationKeepsItsCover(array $first, array $second, array $left, bool $allowed): void
    {
        $this->applicationsEnabling($first, $second);

        $user = $this->signedInPerson();
        $totp = $this->confirmedFactor($user);

        foreach ($left as $type) {
            $this->confirmedFactor($user, $type);
        }

        self::assertSame($allowed, $this->allowsRemoval($user, $totp));
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testTheOnlyFactorMayGoWhenNoApplicationRequiresOne(): void
    {
        $this->applicationsEnabling(['totp'], ['totp']);

        $user = $this->signedInPerson();

        self::assertTrue($this->allowsRemoval($user, $this->confirmedFactor($user), []));
    }

    /**
     * An unlock may restore a disabled factor, so it goes only once another
     * covers the application.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testADisabledFactorIsKeptUntilAnotherCoversTheApplication(): void
    {
        $this->applicationsEnabling(['totp'], ['totp']);

        $user = $this->signedInPerson();
        $totp = $this->confirmedFactor($user);
        $totp->update(['disabled_at' => CarbonImmutable::now()]);

        $this->confirmedFactor($user, 'sms');

        self::assertFalse($this->allowsRemoval($user, $totp));

        $other = $this->confirmedFactor($user);

        self::assertTrue($this->allowsRemoval($user, $totp));

        $other->update(['disabled_at' => CarbonImmutable::now()]);

        self::assertFalse($this->allowsRemoval($user, $totp));
    }

    /**
     * A pending factor is neither cover nor a confirmed factor left.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testAPendingFactorDoesNotCount(): void
    {
        $this->applicationsEnabling(['totp', 'sms'], ['sms']);

        $user = $this->signedInPerson();
        $totp = $this->confirmedFactor($user);

        $this->confirmedFactor($user, 'sms')->update(['status' => 'pending']);

        self::assertFalse($this->allowsRemoval($user, $totp));
    }

    /**
     * One query for the passkeys, however many passkeys and applications.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testAPasskeyCoversOnlyWhileAssociatedAndIsReadInOneQuery(): void
    {
        $this->applicationsEnabling(['totp', 'passkey'], ['totp', 'passkey']);

        $user = $this->signedInPerson();
        $totp = $this->confirmedFactor($user);

        $this->confirmedFactor($user, 'passkey', 'b25l');
        $this->confirmedFactor($user, 'passkey', 'dHdv');

        $factors = FactorSets::stored((string) $user->id);

        DB::enableQueryLog();

        self::assertTrue($this->container()->make(FactorCoverage::class)->allowsRemoval($user, [self::APPLICATION, self::ADMIN], $totp, $factors));
        self::assertCount(1, DB::getQueryLog());

        DB::disableQueryLog();

        PasskeyAssociation::query()->update(['authenticatable_id' => 'someone-else']);

        self::assertFalse($this->allowsRemoval($user, $totp));
    }

    /**
     * @param  list<string>  $first
     * @param  list<string>  $second
     * @return void
     */
    private function applicationsEnabling(array $first, array $second): void
    {
        $this->enablePasskeys(['types' => $first]);

        config()->set('mfa.applications.' . self::ADMIN, ['types' => $second, 'first_factor' => ['method' => 'password', 'channel' => 'password']]);
    }

    /**
     * @param  \Tests\Fixtures\Identities\TestUser  $user
     * @param  \SineMacula\Laravel\Mfa\Models\Factor  $factor
     * @param  list<string>  $applications
     * @return bool
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function allowsRemoval(TestUser $user, Factor $factor, array $applications = [self::APPLICATION, self::ADMIN]): bool
    {
        return $this->container()->make(FactorCoverage::class)->allowsRemoval($user, $applications, $factor, FactorSets::stored((string) $user->id));
    }
}
