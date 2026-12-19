<?php

namespace Wexample\SymfonySecurity\Log;

use Symfony\Component\DependencyInjection\Attribute\AutowireIterator;
use Wexample\SymfonySecurity\Interface\LogMaskerInterface;

/**
 * Hands a string to every masker: what the redaction of the logs applies to
 * each string of a record, for whatever else keeps strings that may hold a
 * secret — a history of the requests made, an audit.
 */
class SecretMasker
{
    /**
     * @param iterable<LogMaskerInterface> $maskers
     */
    public function __construct(
        #[AutowireIterator(LogMaskerInterface::TAG)]
        private readonly iterable $maskers,
    ) {
    }

    public function mask(string $value): string
    {
        foreach ($this->maskers as $masker) {
            $value = $masker->mask($value);
        }

        return $value;
    }
}
