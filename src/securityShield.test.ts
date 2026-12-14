import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SlidingWindowRateLimiter,
  buildSecurityHeaders,
  buildShieldMeta,
  injectSecurityShieldIntoHtml,
  validateViolationReport,
} from './securityShield';

test('buildSecurityHeaders enforces display-capture block, nosniff, no-store, and CSP without X-Frame-Options', () => {
  const headers = buildSecurityHeaders();
  assert.equal(headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(headers['Referrer-Policy'], 'same-origin');
  assert.match(headers['Permissions-Policy'], /display-capture=\(\)/);
  assert.match(headers['Permissions-Policy'], /camera=\(\)/);
  assert.match(headers['Cache-Control'], /no-store/);
  assert.match(headers['Content-Security-Policy'], /object-src 'none'/);
  assert.match(headers['Content-Security-Policy'], /form-action 'self'/);
  assert.equal('X-Frame-Options' in headers, false);
});

test('buildShieldMeta creates deterministic non-PII HMAC trace and marks sensitive routes as high', () => {
  const meta1 = buildShieldMeta({
    sessionId: 'raw-secret-session-id-9999',
    role: 'blo',
    actorLabel: 'blo_ramesh',
    lang: 'bn',
    path: '/blo/dashboard',
    secret: 'test-secret-key',
  });
  const meta2 = buildShieldMeta({
    sessionId: 'raw-secret-session-id-9999',
    role: 'blo',
    actorLabel: 'blo_ramesh',
    lang: 'bn',
    path: '/blo/dashboard',
    secret: 'test-secret-key',
  });

  assert.equal(meta1.traceId, meta2.traceId);
  assert.equal(meta1.watermarkText.includes('raw-secret-session-id-9999'), false);
  assert.match(meta1.traceId, /^ECI-BLO-[A-F0-9]{8}$/);
  assert.equal(meta1.sensitivity, 'high');

  const publicMeta = buildShieldMeta({
    sessionId: 'guest-sess',
    role: 'guest',
    lang: 'en',
    path: '/',
    secret: 'test-secret-key',
  });
  assert.equal(publicMeta.sensitivity, 'standard');
});

test('injectSecurityShieldIntoHtml inserts shield once before </head> and escapes attributes safely', () => {
  const sampleHtml = '<!doctype html><html><head><title>ECI</title></head><body><h1>Hi</h1></body></html>';
  const meta = {
    watermarkText: 'ECI PROTECTED · "TEST"<script>',
    traceId: 'ECI-GUEST-12345678',
    sensitivity: 'high' as const,
    lang: 'en' as const,
  };

  const once = injectSecurityShieldIntoHtml(sampleHtml, meta);
  assert.match(once, /\/css\/eci-security-shield\.css/);
  assert.match(once, /\/js\/eci-security-shield\.js/);
  assert.equal(once.includes('<script>'), false);
  assert.match(once, /&quot;TEST&quot;&lt;script&gt;/);

  const twice = injectSecurityShieldIntoHtml(once, meta);
  assert.equal(twice, once);
});

test('validateViolationReport accepts allowlisted events and strips control characters / rejects unknown types', () => {
  const ok = validateViolationReport({
    type: 'print_screen',
    pagePath: '/voter/ballot\r\nInjected',
    detail: 'Pressed <PrintScreen>\nline2',
  });
  assert.ok(ok);
  assert.equal(ok.type, 'PRINT_SCREEN');
  assert.equal(ok.pagePath.includes('\n'), false);
  assert.equal(ok.detail.includes('<'), false);

  assert.equal(validateViolationReport({ type: 'ARBITRARY_EVENT', pagePath: '/' }), null);
  assert.equal(validateViolationReport(null), null);
});

test('SlidingWindowRateLimiter enforces sliding window quota and recovers after expiry', () => {
  const limiter = new SlidingWindowRateLimiter(3, 10_000);
  const t0 = 1_000_000;

  assert.equal(limiter.check('10.0.0.1', t0).allowed, true);
  assert.equal(limiter.check('10.0.0.1', t0 + 100).allowed, true);
  assert.equal(limiter.check('10.0.0.1', t0 + 200).allowed, true);

  const blocked = limiter.check('10.0.0.1', t0 + 300);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 9);

  // Different IP is unaffected
  assert.equal(limiter.check('10.0.0.2', t0 + 300).allowed, true);

  // Recovers after sliding window passes
  const afterWindow = limiter.check('10.0.0.1', t0 + 10_500);
  assert.equal(afterWindow.allowed, true);
});
