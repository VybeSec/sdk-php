<?php

declare(strict_types=1);

namespace Vybesec\Middleware;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RuntimeException;
use Throwable;
use Vybesec\Vybesec;

final class Psr15Middleware implements MiddlewareInterface
{
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        try {
            $response = $handler->handle($request);

            if ($response->getStatusCode() >= 500) {
                Vybesec::captureException(
                    new RuntimeException(sprintf('%s %s returned %d', $request->getMethod(), $request->getUri()->getPath(), $response->getStatusCode())),
                    [
                        'route' => $request->getUri()->getPath(),
                        'method' => $request->getMethod(),
                        'status_code' => $response->getStatusCode(),
                        'request_body' => $this->requestBody($request),
                        'tags' => ['capturedBy' => 'psr15-middleware'],
                    ]
                );
            }

            return $response;
        } catch (Throwable $e) {
            Vybesec::captureException(
                $e,
                [
                    'route' => $request->getUri()->getPath(),
                    'method' => $request->getMethod(),
                    'status_code' => 500,
                    'request_body' => $this->requestBody($request),
                    'tags' => ['capturedBy' => 'psr15-middleware'],
                ]
            );

            throw $e;
        }
    }

    private function requestBody(ServerRequestInterface $request): ?string
    {
        $body = $request->getBody();
        $raw = (string) $body;

        if (method_exists($body, 'isSeekable') && $body->isSeekable()) {
            $body->rewind();
        }

        return $raw === '' ? null : $raw;
    }
}
