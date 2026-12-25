<?php

namespace Wexample\SymfonySecurity\Tests\Integration;

use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Wexample\SymfonySecurity\Event\RateLimitSecurityEvent;
use Wexample\SymfonySecurity\Tests\Fixtures\App\AppKernel;

/**
 * The fixture controller allows two requests a minute to /limited, and
 * three to the whole controller, counted together under one name.
 */
class RateLimitBundleTest extends KernelTestCase
{
    protected static function getKernelClass(): string
    {
        return AppKernel::class;
    }

    /**
     * @return array{0: list<int>, 1: list<RateLimitSecurityEvent>}
     */
    private function hit(string ...$paths): array
    {
        return $this->hitWith('GET', ...$paths);
    }

    /**
     * @return array{0: list<int>, 1: list<RateLimitSecurityEvent>}
     */
    private function hitWith(string $method, string ...$paths): array
    {
        $kernel = self::bootKernel();
        // The counts live in the application cache, a directory that outlives
        // the kernel; an array cache would not do, the kernel resets it
        // between two requests.
        self::getContainer()->get('cache.app')->clear();
        $events = [];
        self::getContainer()->get('event_dispatcher')->addListener(
            RateLimitSecurityEvent::class,
            static function (RateLimitSecurityEvent $event) use (&$events): void {
                $events[] = $event;
            }
        );

        $statuses = [];
        foreach ($paths as $path) {
            $request = Request::create($path, $method, server: ['REMOTE_ADDR' => '203.0.113.7']);
            $response = $kernel->handle($request, HttpKernelInterface::MAIN_REQUEST, true);
            $statuses[] = $response->getStatusCode();

            if (429 === $response->getStatusCode()) {
                $this->assertGreaterThan(0, (int) $response->headers->get('Retry-After'));
            }
        }

        return [$statuses, $events];
    }

    public function testRefusesBeyondTheLimit(): void
    {
        [$statuses, $events] = $this->hit('/limited', '/limited', '/limited');

        $this->assertSame([200, 200, 429], $statuses);
        $this->assertCount(1, $events);
        $this->assertSame('rate_limit.exceeded', $events[0]->type->value);
        $this->assertSame('203.0.113.7', $events[0]->ip);
        $this->assertSame('limited', $events[0]->extra['limit']);
    }

    public function testClassLimitIsSharedByName(): void
    {
        [$statuses, $events] = $this->hit('/shared', '/shared', '/limited', '/shared');

        $this->assertSame([200, 200, 200, 429], $statuses);
        $this->assertSame('fixture_shared', $events[0]->extra['limit']);
    }

    public function testTwoLimitsWithoutANameOnOneActionCountOnTheirOwn(): void
    {
        [$statuses, $events] = $this->hit(...array_fill(0, 6, '/twice-limited'));

        $this->assertSame([200, 200, 200, 200, 200, 429], $statuses);
        $this->assertCount(1, $events);
        $this->assertSame(5, $events[0]->extra['max']);
    }

    public function testAConfiguredRuleCountsOnlyTheMethodsItNames(): void
    {
        [$reads] = $this->hitWith('GET', '/open', '/open', '/open');
        [$writes, $events] = $this->hitWith('POST', '/open', '/open', '/open');

        $this->assertSame([200, 200, 200], $reads);
        $this->assertSame([200, 200, 429], $writes);
        $this->assertSame('fixture_writes', $events[0]->extra['limit']);
    }

    public function testAConfiguredRuleMatchesByPath(): void
    {
        [$statuses, $events] = $this->hit('/open/mail', '/open/mail', '/open');

        $this->assertSame([200, 429, 200], $statuses);
        $this->assertSame('fixture_mail', $events[0]->extra['limit']);
    }

    public function testAnErrorPageDoesNotSpendASecondToken(): void
    {
        // Two tokens for /open/boom: were the error page's sub-request counted
        // too, the first failure would spend both and the second be refused.
        [$statuses, $events] = $this->hit('/open/boom', '/open/boom', '/open/boom');

        $this->assertSame([500, 500, 429], $statuses);
        $this->assertCount(1, $events);
        $this->assertSame('fixture_boom', $events[0]->extra['limit']);
    }
}
