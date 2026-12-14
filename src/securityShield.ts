import crypto from 'node:crypto';

export type SecurityViolationType =
  | 'PRINT_SCREEN'
  | 'SCREEN_RECORDING_API'
  | 'PRINT_ATTEMPT'
  | 'DEVTOOLS_SHORTCUT'
  | 'DEVTOOLS_OPEN'
  | 'VIEW_SOURCE'
  | 'SAVE_PAGE'
  | 'COPY_ATTEMPT'
  | 'CONTEXT_MENU'
  | 'DOM_TAMPER'
  | 'CAPTURE_SHORTCUT'
  | 'CANVAS_CAPTURE_BLOCKED';

export const ALLOWED_VIOLATION_TYPES: ReadonlySet<SecurityViolationType> = new Set([
  'PRINT_SCREEN',
  'SCREEN_RECORDING_API',
  'PRINT_ATTEMPT',
  'DEVTOOLS_SHORTCUT',
  'DEVTOOLS_OPEN',
  'VIEW_SOURCE',
  'SAVE_PAGE',
  'COPY_ATTEMPT',
  'CONTEXT_MENU',
  'DOM_TAMPER',
  'CAPTURE_SHORTCUT',
  'CANVAS_CAPTURE_BLOCKED',
]);

export interface WatermarkContextInput {
  sessionId: string;
  role: 'admin' | 'blo' | 'voter' | 'guest';
  actorLabel?: string;
  lang: 'bn' | 'en';
  path: string;
  secret: string;
}

export interface ShieldMetaPayload {
  watermarkText: string;
  traceId: string;
  sensitivity: 'high' | 'standard';
  lang: 'bn' | 'en';
}

export interface ValidatedViolationReport {
  type: SecurityViolationType;
  pagePath: string;
  detail: string;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
}

/**
 * Generates strict HTTP security headers tailored for ECI web protection while
 * remaining compatible with preview iframes and Google Fonts.
 */
export function buildSecurityHeaders(): Record<string, string> {
  return {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
    'X-Permitted-Cross-Domain-Policies': 'none',
    'X-Download-Options': 'noopen',
    'Cache-Control': 'no-store, no-cache, must-revalidate, private',
    Pragma: 'no-cache',
    Expires: '0',
    'Permissions-Policy':
      'display-capture=(), camera=(), microphone=(), screen-wake-lock=(), usb=(), payment=()',
    'Content-Security-Policy': [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob:",
      "media-src 'self'",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; '),
  };
}

/**
 * Computes a short, non-PII forensic watermark label using HMAC-SHA256 so any
 * external camera photo or screen capture can be traced to a session without
 * ever exposing raw session IDs, Aadhaar, or credentials in the DOM.
 */
export function buildShieldMeta(input: WatermarkContextInput): ShieldMetaPayload {
  const hmac = crypto
    .createHmac('sha256', input.secret || 'eci-shield-fallback')
    .update(`${input.sessionId}:${input.role}`)
    .digest('hex')
    .slice(0, 8)
    .toUpperCase();

  const roleTag = input.role.toUpperCase();
  const safeActor = (input.actorLabel || '')
    .replace(/[^A-Za-z0-9_/-]/g, '')
    .slice(0, 14)
    .toUpperCase();

  const traceId = `ECI-${roleTag}-${hmac}`;
  const watermarkText = safeActor
    ? `ECI PROTECTED · ${safeActor} · #${hmac}`
    : `ECI PROTECTED · ${roleTag} · #${hmac}`;

  const cleanPath = (input.path || '/').split('?')[0];
  const highSensitivityPrefixes = [
    '/voter/ballot',
    '/voter/vote-success',
    '/voter/services',
    '/voter/register',
    '/blo',
    '/admin',
  ];
  const isHigh = highSensitivityPrefixes.some(
    (prefix) => cleanPath === prefix || cleanPath.startsWith(`${prefix}/`)
  );

  return {
    watermarkText,
    traceId,
    sensitivity: isHigh ? 'high' : 'standard',
    lang: input.lang === 'en' ? 'en' : 'bn',
  };
}

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Injects the anti-capture CSS, forensic meta context, and deferred JS shield
 * into rendered HTML pages automatically without double-injecting.
 */
export function injectSecurityShieldIntoHtml(html: string, meta: ShieldMetaPayload): string {
  if (!html || html.includes('data-eci-shield-injected="1"')) {
    return html;
  }

  const headSnippet = [
    `<meta name="eci-shield" data-eci-shield-injected="1" data-wm="${escapeHtmlAttr(meta.watermarkText)}" data-trace="${escapeHtmlAttr(meta.traceId)}" data-sensitivity="${escapeHtmlAttr(meta.sensitivity)}" data-lang="${escapeHtmlAttr(meta.lang)}">`,
    `<link rel="stylesheet" href="/css/eci-security-shield.css">`,
    `<script src="/js/eci-security-shield.js" defer></script>`,
  ].join('\n  ');

  if (/<\/head>/i.test(html)) {
    return html.replace(/<\/head>/i, `  ${headSnippet}\n</head>`);
  }
  if (/<\/body>/i.test(html)) {
    return html.replace(/<\/body>/i, `  ${headSnippet}\n</body>`);
  }
  return `${html}\n${headSnippet}`;
}

/**
 * Strictly validates and sanitizes client-reported anti-capture security alerts
 * before writing them to the server audit ledger (prevents log injection).
 */
function stripControlChars(input: string, replacement: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code < 32 || code === 127) {
      out += replacement;
    } else {
      out += input[i];
    }
  }
  return out;
}

export function validateViolationReport(raw: unknown): ValidatedViolationReport | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  const rawType = typeof obj.type === 'string' ? obj.type.trim().toUpperCase() : '';

  if (!ALLOWED_VIOLATION_TYPES.has(rawType as SecurityViolationType)) {
    return null;
  }

  const rawPath = typeof obj.pagePath === 'string' ? obj.pagePath.trim() : '/';
  const sanitizedPath = rawPath.startsWith('/')
    ? stripControlChars(rawPath, '').slice(0, 120)
    : '/';

  const rawDetail = typeof obj.detail === 'string' ? obj.detail.trim() : '';
  const sanitizedDetail = stripControlChars(rawDetail, ' ')
    .replace(/[<>]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);

  return {
    type: rawType as SecurityViolationType,
    pagePath: sanitizedPath || '/',
    detail: sanitizedDetail || rawType,
  };
}

/**
 * In-memory sliding-window rate limiter for authentication endpoints and
 * security telemetry endpoints.
 */
export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();
  private readonly maxRequests: number;
  private readonly windowMs: number;

  constructor(maxRequests: number, windowMs: number) {
    this.maxRequests = Math.max(1, Math.trunc(maxRequests));
    this.windowMs = Math.max(1000, Math.trunc(windowMs));
  }

  check(key: string, now = Date.now()): RateLimitResult {
    const normalizedKey = (key || 'unknown').slice(0, 128);
    const cutoff = now - this.windowMs;
    const existing = this.buckets.get(normalizedKey) ?? [];
    const active = existing.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      const oldest = active[0];
      const retryAfterMs = Math.max(1000, oldest + this.windowMs - now);
      this.buckets.set(normalizedKey, active);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.ceil(retryAfterMs / 1000),
      };
    }

    active.push(now);
    this.buckets.set(normalizedKey, active);

    // Opportunistic memory cleanup when map grows large
    if (this.buckets.size > 2000) {
      for (const [k, timestamps] of this.buckets.entries()) {
        if (timestamps.length === 0 || timestamps[timestamps.length - 1] <= cutoff) {
          this.buckets.delete(k);
        }
      }
    }

    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - active.length),
      retryAfterSec: 0,
    };
  }
}
