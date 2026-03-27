<?php

declare(strict_types=1);

namespace Vybesec;

use Throwable;

final class Vybesec
{
    public const SDK_VERSION = '0.1.0';
    public const DEFAULT_INGEST_URL = 'https://vybesec-ingest.hexeldigitalstudio.workers.dev';

    /**
     * @var array<string, mixed>
     */
    private static array $config = [];

    /**
     * @var null|callable(array<string, mixed>):void
     */
    private static $transport = null;

    /**
     * @param array<string, mixed> $config
     */
    public static function init(array $config): void
    {
        self::$config = [
            'key' => (string) ($config['key'] ?? ''),
            'platform' => (string) ($config['platform'] ?? 'other'),
            'runtime' => (string) ($config['runtime'] ?? 'php'),
            'serverPlatform' => (string) ($config['serverPlatform'] ?? self::detectServerPlatform()),
            'environment' => (string) ($config['environment'] ?? self::detectEnvironment()),
            'release' => (string) ($config['release'] ?? ''),
            'ingestUrl' => rtrim((string) ($config['ingestUrl'] ?? self::DEFAULT_INGEST_URL), '/'),
            'timeout' => (float) ($config['timeout'] ?? 2.0),
            'debug' => (bool) ($config['debug'] ?? false),
            'ignoreErrors' => array_values((array) ($config['ignoreErrors'] ?? [])),
        ];

        if (self::$config['platform'] === '') {
            self::$config['platform'] = 'other';
        }
    }

    /**
     * @param null|callable(array<string, mixed>):void $transport
     */
    public static function setTransport($transport): void
    {
        self::$transport = $transport;
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function captureException(Throwable $exception, array $context = []): void
    {
        if (!self::configured()) {
            return;
        }

        $message = Scrubber::scrub($exception->getMessage());
        if (self::isIgnored($message)) {
            return;
        }

        $payload = self::buildPayload($exception, $context);

        try {
            if (is_callable(self::$transport)) {
                (self::$transport)($payload);
                return;
            }

            self::sendPayload($payload);
        } catch (Throwable $sendError) {
            self::debugLog(sprintf('[VybeSec] send failed: %s', $sendError->getMessage()));
        }
    }

    /**
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    public static function buildPayload(Throwable $exception, array $context = []): array
    {
        $requestBody = null;
        if (isset($context['request_body']) && is_string($context['request_body'])) {
            $requestBody = self::truncate(Scrubber::scrub($context['request_body']), 500);
        }

        $payload = [
            'type' => 'error',
            'message' => Scrubber::scrub($exception->getMessage()),
            'stackTrace' => Scrubber::scrub(self::stringifyStack($exception)),
            'errorType' => get_class($exception),
            'source' => 'server',
            'serverRuntime' => (string) self::$config['runtime'],
            'serverPlatform' => (string) self::$config['serverPlatform'],
            'serverRoute' => isset($context['route']) ? (string) $context['route'] : null,
            'serverMethod' => isset($context['method']) ? (string) $context['method'] : null,
            'serverStatusCode' => isset($context['status_code']) ? (int) $context['status_code'] : null,
            'requestBody' => $requestBody,
            'platform' => (string) self::$config['platform'],
            'environment' => (string) self::$config['environment'],
            'release' => (string) self::$config['release'],
            'sdkVersion' => self::SDK_VERSION,
            'timestamp' => (int) floor(microtime(true) * 1000),
            'tags' => isset($context['tags']) && is_array($context['tags']) ? $context['tags'] : [],
            'sessionId' => self::generateSessionId(),
        ];

        return array_filter($payload, static fn ($value) => $value !== null);
    }

    public static function scrubSensitiveData(string $input): string
    {
        return Scrubber::scrub($input);
    }

    public static function resetForTests(): void
    {
        self::$config = [];
        self::$transport = null;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function sendPayload(array $payload): void
    {
        $ingestUrl = sprintf('%s/v1/server-events/%s', self::$config['ingestUrl'], self::$config['key']);
        $body = json_encode([$payload]);
        if ($body === false) {
            return;
        }

        $timeout = (float) self::$config['timeout'];

        if (function_exists('curl_init')) {
            $ch = curl_init($ingestUrl);
            if ($ch === false) {
                return;
            }

            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT_MS => (int) max(1, $timeout * 1000),
                CURLOPT_CONNECTTIMEOUT_MS => (int) max(1, $timeout * 1000),
            ]);

            curl_exec($ch);
            curl_close($ch);
            return;
        }

        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/json\r\n",
                'content' => $body,
                'timeout' => $timeout,
            ],
        ]);

        @file_get_contents($ingestUrl, false, $context);
    }

    private static function configured(): bool
    {
        return isset(self::$config['key']) && trim((string) self::$config['key']) !== '';
    }

    private static function stringifyStack(Throwable $exception): string
    {
        return $exception->getTraceAsString();
    }

    private static function detectEnvironment(): string
    {
        return (string) (getenv('VYBESEC_ENV') ?: getenv('APP_ENV') ?: 'production');
    }

    private static function detectServerPlatform(): string
    {
        if (getenv('VERCEL') !== false) {
            return 'vercel';
        }
        if (getenv('RAILWAY_ENVIRONMENT') !== false) {
            return 'railway';
        }
        if (getenv('RENDER') !== false) {
            return 'render';
        }
        if (getenv('FLY_APP_NAME') !== false) {
            return 'fly';
        }
        if (getenv('REPL_ID') !== false) {
            return 'replit';
        }

        return 'unknown';
    }

    private static function generateSessionId(): string
    {
        try {
            return bin2hex(random_bytes(8));
        } catch (Throwable $e) {
            return substr(sha1((string) microtime(true)), 0, 16);
        }
    }

    private static function truncate(string $value, int $maxLength): string
    {
        if (strlen($value) <= $maxLength) {
            return $value;
        }

        return substr($value, 0, $maxLength);
    }

    private static function isIgnored(string $message): bool
    {
        foreach ((array) (self::$config['ignoreErrors'] ?? []) as $pattern) {
            if (is_string($pattern) && $pattern !== '' && str_contains($message, $pattern)) {
                return true;
            }
        }

        return false;
    }

    private static function debugLog(string $message): void
    {
        if ((bool) (self::$config['debug'] ?? false)) {
            error_log($message);
        }
    }
}
