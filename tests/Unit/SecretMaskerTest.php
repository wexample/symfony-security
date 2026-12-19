<?php

namespace Wexample\SymfonySecurity\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Wexample\SymfonySecurity\Interface\LogMaskerInterface;
use Wexample\SymfonySecurity\Log\Masker\PatternLogMasker;
use Wexample\SymfonySecurity\Log\Masker\QueryParameterLogMasker;
use Wexample\SymfonySecurity\Log\SecretMasker;

class SecretMaskerTest extends TestCase
{
    public function testAStringGoesThroughEveryMaskerInTurn(): void
    {
        $masker = new SecretMasker([
            new QueryParameterLogMasker(['token']),
            new PatternLogMasker(['/(?<=Bearer )\S+/']),
        ]);

        $this->assertSame(
            'GET https://remote.test/rows?token='.LogMaskerInterface::REDACTED.'&page=2 refused Bearer '.LogMaskerInterface::REDACTED,
            $masker->mask('GET https://remote.test/rows?token=tok3n&page=2 refused Bearer abc.def')
        );
    }

    public function testWithoutAMaskerTheStringIsLeftAsItIs(): void
    {
        $this->assertSame('https://remote.test/rows?token=tok3n', new SecretMasker([])->mask('https://remote.test/rows?token=tok3n'));
    }
}
