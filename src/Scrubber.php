<?php

declare(strict_types=1);

namespace Vybesec;

final class Scrubber
{
    /**
     * @var array<string, string>
     */
    private const PATTERNS = [
        '/sk-[a-zA-Z0-9]{20,}/' => '[api-key]',
        '/pk_live_[a-zA-Z0-9]{20,}/' => '[stripe-key]',
        '/whsec_[a-zA-Z0-9]{20,}/' => '[webhook-secret]',
        '/Bearer\s+[a-zA-Z0-9\-_.]{20,}/' => 'Bearer [token]',
        '/eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/' => '[jwt]',
        '/\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/' => '[email]',
        '/\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b/' => '[card]',
        '/\b\d{3}-\d{2}-\d{4}\b/' => '[ssn]',
        '/"password"\s*:\s*"[^"]+"/i' => '"password":"[redacted]"',
        '/"secret"\s*:\s*"[^"]+"/i' => '"secret":"[redacted]"',
        '/"token"\s*:\s*"[^"]+"/i' => '"token":"[redacted]"',
    ];

    public static function scrub(string $input): string
    {
        $output = $input;
        foreach (self::PATTERNS as $pattern => $replacement) {
            $output = (string) preg_replace($pattern, $replacement, $output);
        }

        return $output;
    }
}
