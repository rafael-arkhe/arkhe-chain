<?php

declare(strict_types=1);

namespace Arkhe\Laravel\Tests;

/**
 * Suíte de contrato determinístico para validação de identificadores e configuração do RunReporter.
 */
final class RunReporterContractTest
{
    private const ID_PATTERN = '/^[A-Za-z0-9._@+\-\/:]{1,128}$/';

    public static function verifyIdentifierPattern(): void
    {
        if (! preg_match(self::ID_PATTERN, 'billing-cron:2026-10-30T12:00Z')) {
            throw new \RuntimeException('Identificador canônico rejeitado indevidamente.');
        }
        if (preg_match(self::ID_PATTERN, "invalido com espaco
")) {
            throw new \RuntimeException('Identificador malformado aceito indevidamente.');
        }
    }
}
