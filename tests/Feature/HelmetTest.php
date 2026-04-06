<?php

namespace Quill\Helmet\Tests\Feature;

use Quill\Helmet\Tests\TestCase;
use Quill\Helmet\Helmet;
use Quill\Http\HttpResponse;

class HelmetTest extends TestCase
{
    /**
     * Verify that the middleware injects default security headers correctly.
     */
    public function test_default_security_headers(): void
    {
        $middleware = Helmet::new();
        $request = $this->createRequest('GET', '/');
        
        $response = $middleware->handle($request, $this->getNextHandler(200, ['data' => 'protected']));
        
        $this->assertEquals(200, $response->status);
        $this->assertEquals('nosniff', $response->headers['X-Content-Type-Options']);
        $this->assertEquals('SAMEORIGIN', $response->headers['X-Frame-Options']);
        $this->assertEquals('1; mode=block', $response->headers['X-XSS-Protection']);
        $this->assertEquals('no-referrer', $response->headers['Referrer-Policy']);
        $this->assertArrayHasKey('Content-Security-Policy', $response->headers);
        $this->assertStringContainsString("default-src 'self'", $response->headers['Content-Security-Policy']);
    }

    /**
     * Verify that custom CSP and HSTS headers are applied correctly.
     */
    public function test_custom_security_headers(): void
    {
        $middleware = Helmet::new([
            'csp' => "default-src 'none'",
            'hsts' => "max-age=31536000; includeSubDomains"
        ]);
        
        $request = $this->createRequest();
        $response = $middleware->handle($request, $this->getNextHandler());
        
        $this->assertEquals("default-src 'none'", $response->headers['Content-Security-Policy']);
        $this->assertEquals("max-age=31536000; includeSubDomains", $response->headers['Strict-Transport-Security']);
    }
}
