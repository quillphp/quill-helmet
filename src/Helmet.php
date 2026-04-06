<?php

declare(strict_types=1);

namespace Quill\Helmet;

use Quill\Contracts\ConfigurableMiddleware;
use Quill\Contracts\MiddlewareInterface;
use Quill\Http\Request;
use Quill\Http\HttpResponse;

/**
 * Helmet security middleware for Quill.
 * Sets various HTTP headers to enhance API security.
 */
class Helmet implements MiddlewareInterface
{
    use ConfigurableMiddleware;

    /** @var array<string, mixed> */
    protected array $config = [];



    /**
     * @param array<string, mixed> $config
     */
    public function __construct(array $config = [])
    {
        $this->config = array_merge(self::defaults(), $config);
    }

    /**
     * @return array<string, mixed>
     */
    protected static function defaults(): array
    {
        return [
            'hsts'              => 'max-age=31536000; includeSubDomains',
            'no_sniff'          => 'nosniff',
            'frame_options'     => 'SAMEORIGIN',
            'xss_protection'    => '1; mode=block',
            'referrer_policy'   => 'no-referrer',
            'csp'               => "default-src 'self'; script-src 'self'; object-src 'none';",
        ];
    }

    public function handle(Request $request, callable $next): mixed
    {
        /** @var mixed $response */
        $response = $next($request);

        if ($response instanceof HttpResponse) {
            $headers = [
                'Strict-Transport-Security' => $this->config['hsts'],
                'X-Content-Type-Options'    => $this->config['no_sniff'],
                'X-Frame-Options'           => $this->config['frame_options'],
                'X-XSS-Protection'          => $this->config['xss_protection'],
                'Referrer-Policy'           => $this->config['referrer_policy'],
            ];

            if ($this->config['csp']) {
                $headers['Content-Security-Policy'] = $this->config['csp'];
            }

            $response->headers = array_merge($response->headers, $headers);
        }

        return $response;
    }
}
