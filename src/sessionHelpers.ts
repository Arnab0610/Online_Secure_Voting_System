import type { IncomingHttpHeaders } from 'node:http';

export const SESSION_COOKIE_NAME = 'eci_evm_sid';

function firstHeaderValue(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return (value[0] || '').trim();
  return typeof value === 'string' ? value.split(',')[0].trim() : '';
}

/**
 * Determines whether the browser is accessing the app over HTTPS
 * (either directly, behind Cloud Run / AI Studio reverse proxies, or inside an HTTPS iframe).
 */
export function isBrowserHttpsRequest(
  headers: IncomingHttpHeaders,
  reqSecure = false
): boolean {
  if (reqSecure) return true;

  const forwardedProto = firstHeaderValue(headers['x-forwarded-proto']).toLowerCase();
  if (forwardedProto === 'https') return true;

  const origin = firstHeaderValue(headers.origin).toLowerCase();
  if (origin.startsWith('https://')) return true;

  const referer = firstHeaderValue(headers.referer).toLowerCase();
  if (referer.startsWith('https://')) return true;

  const host = (
    firstHeaderValue(headers['x-forwarded-host']) ||
    firstHeaderValue(headers.host)
  ).toLowerCase();
  if (host.endsWith('.run.app')) return true;

  return false;
}

/**
 * Upgrades the session Set-Cookie header to include Secure, SameSite=None, and Partitioned
 * for HTTPS browser sessions (works in both cross-site iframes and top-level browser tabs).
 */
export function upgradeSessionSetCookie(
  headerValue: string | string[] | number,
  cookieName: string = SESSION_COOKIE_NAME,
  isHttps = true
): string | string[] | number {
  if (!isHttps || typeof headerValue === 'number') {
    return headerValue;
  }

  const upgradeOne = (cookieStr: string): string => {
    if (!cookieStr.startsWith(`${cookieName}=`)) {
      return cookieStr;
    }
    let updated = cookieStr;
    if (/;\s*SameSite=[^;]*/i.test(updated)) {
      updated = updated.replace(/;\s*SameSite=[^;]*/i, '; SameSite=None');
    } else {
      updated += '; SameSite=None';
    }
    if (!/;\s*HttpOnly\b/i.test(updated)) {
      updated += '; HttpOnly';
    }
    if (!/;\s*Secure\b/i.test(updated)) {
      updated += '; Secure';
    }
    if (!/;\s*Partitioned\b/i.test(updated)) {
      updated += '; Partitioned';
    }
    return updated;
  };

  if (Array.isArray(headerValue)) {
    return headerValue.map(upgradeOne);
  }
  return upgradeOne(headerValue);
}

/**
 * Verifies that cookie-authenticated state-changing browser requests come from the same host
 * (comparing Origin against X-Forwarded-Host or Host) or include X-Requested-With.
 */
export function isAllowedMutationOrigin(headers: IncomingHttpHeaders): boolean {
  const xRequestedWith = firstHeaderValue(headers['x-requested-with']);
  if (xRequestedWith) return true;

  const origin = firstHeaderValue(headers.origin);
  if (!origin) return true;
  if (origin === 'null') return false;

  let originHost = '';
  try {
    originHost = new URL(origin).host.toLowerCase();
  } catch {
    return false;
  }

  const allowedHosts = new Set<string>();
  const forwardedHost = firstHeaderValue(headers['x-forwarded-host']).toLowerCase();
  const directHost = firstHeaderValue(headers.host).toLowerCase();
  if (forwardedHost) allowedHosts.add(forwardedHost);
  if (directHost) allowedHosts.add(directHost);

  return allowedHosts.has(originHost);
}
