import type { FindingInput } from '../types.ts';
import type { SafeHttpResponse } from '../safety.ts';
import type { ModuleScanResult } from './headerScanner.ts';

interface ParsedCookieMeta {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  hasExpiration: boolean;
  path: string | null;
  domain: string | null;
  isSensitiveName: boolean;
}

const SENSITIVE_NAME_PATTERN = /(sess|session|auth|token|jwt|sid|csrf|xsrf|login|user|admin|remember|credential|api[_-]?key)/i;

/**
 * Parses Set-Cookie header metadata without EVER storing or returning the raw cookie value.
 */
function parseCookieMetadata(rawHeader: string): ParsedCookieMeta | null {
  const parts = rawHeader.split(';').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return null;

  const firstPart = parts[0];
  const eqIndex = firstPart.indexOf('=');
  const name = (eqIndex >= 0 ? firstPart.slice(0, eqIndex) : firstPart).trim();
  if (!name) return null;

  let secure = false;
  let httpOnly = false;
  let sameSite: string | null = null;
  let hasExpiration = false;
  let path: string | null = null;
  let domain: string | null = null;

  for (let i = 1; i < parts.length; i++) {
    const attr = parts[i];
    const attrEq = attr.indexOf('=');
    const key = (attrEq >= 0 ? attr.slice(0, attrEq) : attr).trim().toLowerCase();
    const val = attrEq >= 0 ? attr.slice(attrEq + 1).trim() : '';

    if (key === 'secure') secure = true;
    else if (key === 'httponly') httpOnly = true;
    else if (key === 'samesite') sameSite = val || 'unspecified';
    else if (key === 'expires' || key === 'max-age') hasExpiration = true;
    else if (key === 'path') path = val || '/';
    else if (key === 'domain') domain = val;
  }

  return {
    name,
    secure,
    httpOnly,
    sameSite,
    hasExpiration,
    path,
    domain,
    isSensitiveName: SENSITIVE_NAME_PATTERN.test(name),
  };
}

export function runCookieScanner(response: SafeHttpResponse): ModuleScanResult {
  const findings: FindingInput[] = [];
  const checks: ModuleScanResult['checks'] = [];
  const isHttps = response.url.startsWith('https://');
  const rawCookies = response.rawSetCookies ?? [];

  if (rawCookies.length === 0) {
    checks.push({
      module: 'Cookie Security',
      name: 'Set-Cookie Inspection',
      outcome: 'info',
      summary: 'No cookies returned on initial HTTP response',
    });
    findings.push({
      checkKey: 'cookie:none',
      module: 'Cookie Security',
      title: 'No Cookies Issued on Initial Response',
      severity: 'Informational',
      status: 'pass',
      description:
        'The target URL did not set any Set-Cookie headers on the unauthenticated landing request. Note that session cookies may still be issued after authentication or on API endpoints.',
      evidence: '0 Set-Cookie headers observed (cookie values are never collected by SafeLab).',
      potentialImpact: 'No immediate cookie exposure was observed on this public page.',
      recommendedRemediation:
        'When your application issues authentication cookies (such as on login routes), ensure Secure, HttpOnly, and SameSite attributes are applied.',
      technicalExplanation:
        'SafeLab inspects only cookie attribute flags from the HTTP response headers and never logs or persists credential values.',
      whyItMatters:
        'Static or unauthenticated pages often do not issue cookies until a user signs in, so always verify authenticated routes in a controlled lab too.',
      secureConfigExample: `Set-Cookie: session_id=[REDACTED]; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600`,
      secureConfigLang: 'http',
    });
    return { findings, checks };
  }

  const parsedCookies = rawCookies
    .map(parseCookieMetadata)
    .filter((c): c is ParsedCookieMeta => c !== null);

  for (const cookie of parsedCookies) {
    const missingFlags: string[] = [];
    if (!cookie.secure) missingFlags.push('Secure');
    if (!cookie.httpOnly) missingFlags.push('HttpOnly');
    if (!cookie.sameSite) missingFlags.push('SameSite');

    if (missingFlags.length === 0 && cookie.sameSite?.toLowerCase() !== 'none') {
      checks.push({
        module: 'Cookie Security',
        name: `Cookie: ${cookie.name}`,
        outcome: 'pass',
        summary: `Protected (Secure, HttpOnly, SameSite=${cookie.sameSite})`,
      });
      continue;
    }

    checks.push({
      module: 'Cookie Security',
      name: `Cookie: ${cookie.name}`,
      outcome: cookie.isSensitiveName ? 'fail' : 'warning',
      summary: missingFlags.length > 0 ? `Missing: ${missingFlags.join(', ')}` : `SameSite=${cookie.sameSite}`,
    });

    const redactedEvidence = `Cookie "${cookie.name}" [value redacted] — Attributes: Secure=${cookie.secure}, HttpOnly=${cookie.httpOnly}, SameSite=${cookie.sameSite ?? 'missing'}, Expiration=${cookie.hasExpiration ? 'set' : 'session'}, Path=${cookie.path ?? 'default'}`;

    if (!cookie.secure) {
      findings.push({
        checkKey: `cookie:secure:${cookie.name.toLowerCase()}`,
        module: 'Cookie Security',
        title: `Cookie "${cookie.name}" Missing Secure Flag`,
        severity: cookie.isSensitiveName || !isHttps ? 'High' : 'Medium',
        status: 'issue',
        description: `The cookie "${cookie.name}" does not include the Secure attribute, allowing browsers to transmit it over unencrypted HTTP connections.`,
        evidence: redactedEvidence,
        potentialImpact:
          'If a user accidentally visits an HTTP URL for this domain, the browser may send this cookie in plaintext, allowing passive interception on shared networks.',
        recommendedRemediation:
          'Add the Secure flag to all cookies carrying session state, tokens, or user identifiers, and serve the site exclusively over HTTPS.',
        technicalExplanation:
          'The Secure directive instructs browsers to attach the cookie only to encrypted HTTPS requests.',
        whyItMatters:
          'Without the Secure flag, even a site that mostly uses HTTPS can accidentally leak session cookies over a single stray HTTP request.',
        secureConfigExample: `SESSION_COOKIE_SECURE = True  # Django\nCSRF_COOKIE_SECURE = True`,
        secureConfigLang: 'python',
        referenceUrl: 'https://owasp.org/www-community/controls/SecureCookieAttribute',
      });
    }

    if (!cookie.httpOnly) {
      findings.push({
        checkKey: `cookie:httponly:${cookie.name.toLowerCase()}`,
        module: 'Cookie Security',
        title: `Cookie "${cookie.name}" Missing HttpOnly Flag`,
        severity: cookie.isSensitiveName ? 'High' : 'Low',
        status: 'issue',
        description: `The cookie "${cookie.name}" is accessible to client-side JavaScript via document.cookie because the HttpOnly flag is not set.`,
        evidence: redactedEvidence,
        potentialImpact:
          'If an XSS vulnerability exists anywhere on the origin, attacker-injected JavaScript can read this cookie directly and hijack user sessions.',
        recommendedRemediation:
          'Set the HttpOnly attribute on all session and authentication cookies unless client-side JavaScript explicitly requires reading the value (such as a double-submit CSRF token).',
        technicalExplanation:
          'HttpOnly prevents browser JavaScript APIs from reading or modifying a cookie while still sending it automatically with HTTP requests.',
        whyItMatters:
          'Session cookies rarely need to be touched by frontend code. Hiding them from JavaScript drastically shrinks the damage of an XSS bug.',
        secureConfigExample: `SESSION_COOKIE_HTTPONLY = True  # Django\nSet-Cookie: ${cookie.name}=[REDACTED]; HttpOnly; Secure; SameSite=Lax`,
        secureConfigLang: 'python',
        referenceUrl: 'https://owasp.org/www-community/HttpOnly',
      });
    }

    if (!cookie.sameSite || cookie.sameSite.toLowerCase() === 'none') {
      findings.push({
        checkKey: `cookie:samesite:${cookie.name.toLowerCase()}`,
        module: 'Cookie Security',
        title: `Cookie "${cookie.name}" Missing Restrictive SameSite Attribute`,
        severity: cookie.isSensitiveName ? 'Medium' : 'Low',
        status: 'issue',
        description: cookie.sameSite
          ? `The cookie "${cookie.name}" specifies SameSite=None, meaning it is sent with cross-site requests.`
          : `The cookie "${cookie.name}" does not explicitly declare a SameSite attribute.`,
        evidence: redactedEvidence,
        potentialImpact:
          'Cross-site request forgery (CSRF) protections are weakened if sensitive cookies are sent automatically when a user visits another website.',
        recommendedRemediation:
          'Configure SameSite=Lax for standard web sessions or SameSite=Strict for high-sensitivity administrative cookies. Reserve SameSite=None (always paired with Secure) strictly for intentional cross-site flows.',
        technicalExplanation:
          'SameSite restricts whether browsers send a cookie alongside requests initiated from third-party domains.',
        whyItMatters:
          'It acts as a reliable browser-level barrier against forged form submissions and unintended cross-site state changes.',
        secureConfigExample: `SESSION_COOKIE_SAMESITE = "Lax"  # Django`,
        secureConfigLang: 'python',
        referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value',
      });
    }

    if (cookie.isSensitiveName && !cookie.hasExpiration) {
      findings.push({
        checkKey: `cookie:expiry:${cookie.name.toLowerCase()}`,
        module: 'Cookie Security',
        title: `Cookie "${cookie.name}" Uses Default Browser Session Lifetime`,
        severity: 'Informational',
        status: 'issue',
        description: `The cookie "${cookie.name}" has no explicit Max-Age or Expires directive. While browser-session cookies clear when the browser fully closes, server-side session expiration remains important.`,
        evidence: redactedEvidence,
        potentialImpact:
          'Many modern browsers restore open tabs on restart, keeping session cookies alive longer than expected if the server does not enforce idle timeouts.',
        recommendedRemediation:
          'Verify that server-side session lifetimes and idle timeouts are explicitly enforced regardless of cookie expiration attributes.',
        technicalExplanation:
          'Cookie expiration controls only client storage; authentication validity must always be checked on the server.',
        whyItMatters:
          'Students often confuse missing Expires with instant logout. Enforcing expiration on the backend ensures stolen or old sessions stop working.',
        secureConfigExample: `SESSION_COOKIE_AGE = 3600  # 1 hour server-side & cookie max-age`,
        secureConfigLang: 'python',
      });
    }
  }

  return { findings, checks };
}
