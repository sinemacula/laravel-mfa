<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Seams\Enums;

/**
 * An authentication layer's own reasons for refusing a completion.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
enum SessionRefusal: string
{
    case CROSS_SITE_REQUEST = 'cross_site_request';
}
