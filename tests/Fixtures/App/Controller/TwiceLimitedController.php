<?php

namespace Wexample\SymfonySecurity\Tests\Fixtures\App\Controller;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Wexample\SymfonySecurity\Attribute\RateLimit;

/**
 * Two limits without a name on one action: the class's, by the hour, and the
 * action's own, by the minute.
 */
#[RateLimit(100, '1 hour')]
class TwiceLimitedController
{
    #[Route('/twice-limited', name: 'twice_limited')]
    #[RateLimit(5, '1 minute')]
    public function twiceLimited(): Response
    {
        return new Response('ok');
    }
}
