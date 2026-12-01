<?php

declare(strict_types = 1);

namespace Tests\Unit\Assurance;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Mfa\Assurance\Evaluation;
use SineMacula\Laravel\Mfa\Enums\AssuranceLevel;
use SineMacula\Laravel\Mfa\Enums\RequirementPart;
use SineMacula\Laravel\Mfa\Requirements\Requirement;

/**
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(Evaluation::class)]
final class EvaluationTest extends TestCase
{
    /**
     * @return void
     */
    public function testAnEvaluationKeepsEachAnswer(): void
    {
        $evaluation = new Evaluation(
            accepted: true,
            multifactor: false,
            level: AssuranceLevel::AAL1,
            phishingResistant: false,
            restricted: true,
            amr: ['sms', 'otp', 'mca'],
            met: [RequirementPart::ADDITIONAL_VERIFICATION],
            unmet: [RequirementPart::MULTIFACTOR, RequirementPart::MINIMUM_LEVEL],
        );

        self::assertTrue($evaluation->accepted);
        self::assertFalse($evaluation->multifactor);
        self::assertSame(AssuranceLevel::AAL1, $evaluation->level);
        self::assertFalse($evaluation->phishingResistant);
        self::assertTrue($evaluation->restricted);
        self::assertSame(['sms', 'otp', 'mca'], $evaluation->amr);
        self::assertSame([RequirementPart::ADDITIONAL_VERIFICATION], $evaluation->met);
        self::assertSame([RequirementPart::MULTIFACTOR, RequirementPart::MINIMUM_LEVEL], $evaluation->unmet);
        self::assertFalse($evaluation->meetsRequirement());
    }

    /**
     * Including an empty one.
     *
     * @return void
     */
    public function testAnEvaluationWithNothingUnmetMeetsTheRequirement(): void
    {
        $met = new Evaluation(true, true, AssuranceLevel::AAL2, true, false, ['pop', 'user', 'mfa'], [RequirementPart::MULTIFACTOR, RequirementPart::PHISHING_RESISTANCE], []);

        self::assertTrue($met->meetsRequirement());
        self::assertTrue((new Evaluation(false, false, AssuranceLevel::UNCLASSIFIED, false, false, [], [], []))->meetsRequirement());
    }

    /**
     * @return iterable<string, array{list<string>, list<\SineMacula\Laravel\Mfa\Enums\RequirementPart>, list<\SineMacula\Laravel\Mfa\Enums\RequirementPart>, string}>
     */
    public static function provideInvalidEvaluations(): iterable
    {
        yield 'a blank amr value' => [['otp', ' '], [], [], 'An amr value must not be blank.'];
        yield 'an empty amr value' => [[''], [], [], 'An amr value must not be blank.'];
        yield 'a repeated amr value' => [['otp', 'mfa', 'otp'], [], [], 'The amr value [otp] is listed more than once.'];
        yield 'a repeated met part' => [[], [RequirementPart::MULTIFACTOR, RequirementPart::MULTIFACTOR], [], 'The [multifactor] part is listed more than once.'];
        yield 'a repeated unmet part' => [
            [],
            [],
            [RequirementPart::MINIMUM_LEVEL, RequirementPart::MULTIFACTOR, RequirementPart::MINIMUM_LEVEL],
            'The [minimum_level] part is listed more than once.',
        ];
        yield 'a part both met and unmet' => [
            [],
            [RequirementPart::PHISHING_RESISTANCE],
            [RequirementPart::PHISHING_RESISTANCE],
            'The [phishing_resistance] part cannot be both met and unmet.',
        ];
    }

    /**
     * A repeated `amr` value or part, or a part both met and unmet.
     *
     * @param  list<string>  $amr
     * @param  list<\SineMacula\Laravel\Mfa\Enums\RequirementPart>  $met
     * @param  list<\SineMacula\Laravel\Mfa\Enums\RequirementPart>  $unmet
     * @param  string  $message
     * @return void
     */
    #[DataProvider('provideInvalidEvaluations')]
    public function testAnInconsistentEvaluationIsRefused(array $amr, array $met, array $unmet, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new Evaluation(true, false, AssuranceLevel::AAL1, false, false, $amr, $met, $unmet);
    }

    /**
     * An additional verification by a multifactor first factor alone, and a
     * level that is classified.
     *
     * @return void
     */
    public function testAPartIsMetWhenTheCombinationProvidesIt(): void
    {
        $met        = [RequirementPart::ADDITIONAL_VERIFICATION, RequirementPart::MULTIFACTOR, RequirementPart::MINIMUM_LEVEL, RequirementPart::PHISHING_RESISTANCE];
        $evaluation = new Evaluation(false, true, AssuranceLevel::AAL2, true, false, ['pop', 'user', 'mfa'], $met, []);

        self::assertSame($met, $evaluation->met);
        self::assertTrue($evaluation->meetsRequirement());
        $aal1 = new Evaluation(true, false, AssuranceLevel::AAL1, false, false, ['otp', 'mca'], [RequirementPart::MINIMUM_LEVEL], []);

        self::assertSame([RequirementPart::MINIMUM_LEVEL], $aal1->met);
    }

    /**
     * @return iterable<string, array{bool, bool, \SineMacula\Laravel\Mfa\Enums\AssuranceLevel, bool, list<string>, list<\SineMacula\Laravel\Mfa\Enums\RequirementPart>, string}>
     */
    public static function provideContradictoryEvaluations(): iterable
    {
        yield 'an additional verification met without an accepted combination' => [
            false, false, AssuranceLevel::AAL1, false, [], [RequirementPart::ADDITIONAL_VERIFICATION],
            'The [additional_verification] part cannot be met by a combination that does not provide it.',
        ];
        yield 'multifactor met without multifactor' => [
            true, false, AssuranceLevel::AAL2, false, [], [RequirementPart::MULTIFACTOR],
            'The [multifactor] part cannot be met by a combination that does not provide it.',
        ];
        yield 'a minimum level met while unclassified' => [
            true, true, AssuranceLevel::UNCLASSIFIED, false, [], [RequirementPart::MINIMUM_LEVEL],
            'The [minimum_level] part cannot be met by a combination that does not provide it.',
        ];
        yield 'phishing resistance met without it' => [
            true, true, AssuranceLevel::AAL2, false, [], [RequirementPart::PHISHING_RESISTANCE],
            'The [phishing_resistance] part cannot be met by a combination that does not provide it.',
        ];
        yield 'mfa without multifactor' => [
            true, false, AssuranceLevel::AAL1, false, ['otp', 'mfa'], [],
            'The amr value [mfa] needs a multifactor combination.',
        ];
        yield 'mca with multifactor' => [
            true, true, AssuranceLevel::AAL2, false, ['otp', 'mca'], [],
            'The amr value [mca] needs an accepted combination that is not multifactor.',
        ];
        yield 'mca without an accepted combination' => [
            false, false, AssuranceLevel::UNCLASSIFIED, false, ['mca'], [],
            'The amr value [mca] needs an accepted combination that is not multifactor.',
        ];
    }

    /**
     * A part met or a reserved `amr` value that its own answers rule out.
     *
     * @param  bool  $accepted
     * @param  bool  $multifactor
     * @param  \SineMacula\Laravel\Mfa\Enums\AssuranceLevel  $level
     * @param  bool  $phishingResistant
     * @param  list<string>  $amr
     * @param  list<\SineMacula\Laravel\Mfa\Enums\RequirementPart>  $met
     * @param  string  $message
     * @return void
     */
    #[DataProvider('provideContradictoryEvaluations')]
    public function testAContradictoryEvaluationIsRefused(
        bool $accepted,
        bool $multifactor,
        AssuranceLevel $level,
        bool $phishingResistant,
        array $amr,
        array $met,
        string $message,
    ): void {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new Evaluation($accepted, $multifactor, $level, $phishingResistant, false, $amr, $met, []);
    }

    /**
     * In whatever order the parts are listed.
     *
     * @return void
     */
    public function testAnEvaluationJudgingEveryPartAskedPasses(): void
    {
        $requirement = Requirement::none()->withUnrestricted()->withMinimumLevel(AssuranceLevel::AAL2)->withMultifactor();

        $all     = [RequirementPart::MULTIFACTOR, RequirementPart::MINIMUM_LEVEL, RequirementPart::UNRESTRICTED];
        $met     = new Evaluation(true, true, AssuranceLevel::AAL2, false, false, ['otp', 'mfa'], $all, []);
        $unmet   = [RequirementPart::MINIMUM_LEVEL, RequirementPart::MULTIFACTOR];
        $partial = new Evaluation(true, true, AssuranceLevel::AAL2, false, false, ['otp', 'mfa'], [RequirementPart::UNRESTRICTED], $unmet);

        $met->assertJudges($requirement);
        $partial->assertJudges($requirement);

        self::assertSame($all, $met->met);
    }

    /**
     * @return iterable<string, array{\SineMacula\Laravel\Mfa\Requirements\Requirement, string}>
     */
    public static function provideMisjudgedRequirements(): iterable
    {
        yield 'a part left out' => [
            Requirement::none()->withMultifactor()->withUnrestricted(),
            'The evaluation judges [multifactor] but the requirement asks [multifactor, unrestricted].',
        ];
        yield 'a part not asked' => [Requirement::none(), 'The evaluation judges [multifactor] but the requirement asks [].'];
    }

    /**
     * A policy unaware of a part fails closed rather than passing it.
     *
     * @param  \SineMacula\Laravel\Mfa\Requirements\Requirement  $requirement
     * @param  string  $message
     * @return void
     */
    #[DataProvider('provideMisjudgedRequirements')]
    public function testAnEvaluationNotJudgingTheRequirementIsRefused(Requirement $requirement, string $message): void
    {
        $evaluation = new Evaluation(true, true, AssuranceLevel::AAL2, false, false, ['otp', 'mfa'], [RequirementPart::MULTIFACTOR], []);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $evaluation->assertJudges($requirement);
    }

    /**
     * Snake_case keys and the values of the level and the parts.
     *
     * @return void
     */
    public function testTheSerializedForm(): void
    {
        $met        = [RequirementPart::ADDITIONAL_VERIFICATION, RequirementPart::MULTIFACTOR];
        $evaluation = new Evaluation(true, true, AssuranceLevel::AAL2, false, false, ['otp', 'mfa'], $met, [RequirementPart::PHISHING_RESISTANCE]);

        $expected = [
            'accepted'           => true,
            'multifactor'        => true,
            'level'              => 'aal2',
            'phishing_resistant' => false,
            'restricted'         => false,
            'amr'                => ['otp', 'mfa'],
            'met'                => ['additional_verification', 'multifactor'],
            'unmet'              => ['phishing_resistance'],
        ];

        self::assertSame($expected, $evaluation->toArray());
        self::assertSame($expected, $evaluation->jsonSerialize());
        self::assertSame(
            '{"accepted":false,"multifactor":false,"level":"unclassified","phishing_resistant":false,"restricted":true,"amr":[],"met":[],"unmet":["multifactor"]}',
            json_encode(new Evaluation(false, false, AssuranceLevel::UNCLASSIFIED, false, true, [], [], [RequirementPart::MULTIFACTOR])),
        );
    }
}
