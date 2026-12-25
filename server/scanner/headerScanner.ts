import type { FindingInput, ModuleCheckItem } from '../types.ts';
import { sanitizeHeaderDisplay, type SafeHttpResponse } from '../safety.ts';

export interface ModuleScanResult {
  findings: FindingInput[];
  checks: ModuleCheckItem[];
}

export function runHeaderScanner(response: SafeHttpResponse): ModuleScanResult {
  const findings: FindingInput[] = [];
  const checks: ModuleCheckItem[] = [];
  const headers = response.headers;
  const isHttps = response.url.startsWith('https://');

  // 1. Content-Security-Policy
  const csp = sanitizeHeaderDisplay(headers['content-security-policy']).trim();
  if (!csp) {
    checks.push({
      module: 'Security Headers',
      name: 'Content-Security-Policy',
      outcome: 'warning',
      summary: 'Header is missing',
    });
    findings.push({
      checkKey: 'header:csp:missing',
      module: 'Security Headers',
      title: 'Missing Content-Security-Policy (CSP) Header',
      severity: 'Medium',
      status: 'issue',
      description:
        'The HTTP response does not include a Content-Security-Policy header to restrict which scripts, styles, images, and frames the browser may load.',
      evidence: 'Response header "Content-Security-Policy" was not present.',
      potentialImpact:
        'Without a CSP, if a cross-site scripting (XSS) flaw or untrusted script injection exists elsewhere in the application, the browser has no policy blocking unauthorized script execution or data exfiltration.',
      recommendedRemediation:
        'Define a strict Content-Security-Policy starting with default-src \'self\' and explicitly allowlist only trusted script, style, font, and image origins. Roll out using Content-Security-Policy-Report-Only first to avoid breaking legitimate assets.',
      technicalExplanation:
        'CSP is an HTTP response header that acts as an allowlist enforced by modern browsers. It limits where executable code and media resources may originate, providing defense-in-depth against XSS and clickjacking (via frame-ancestors).',
      whyItMatters:
        'Think of CSP like a guest list at a building entrance: even if an attacker slips a malicious script tag into a page, the browser checks the policy and refuses to run scripts from unapproved sources.',
      secureConfigExample: `add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self';" always;`,
      secureConfigLang: 'nginx',
      referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
    });
  } else {
    const weakSignals: string[] = [];
    if (/'unsafe-inline'/i.test(csp)) weakSignals.push("uses 'unsafe-inline'");
    if (/'unsafe-eval'/i.test(csp)) weakSignals.push("uses 'unsafe-eval'");
    if (/default-src\s+\*/i.test(csp) || /script-src[^;]*\s\*(?:\s|;|$)/i.test(csp)) {
      weakSignals.push('contains wildcard (*) source');
    }
    if (!/frame-ancestors/i.test(csp)) {
      weakSignals.push("does not define 'frame-ancestors'");
    }

    if (weakSignals.length > 0) {
      checks.push({
        module: 'Security Headers',
        name: 'Content-Security-Policy',
        outcome: 'warning',
        summary: `Present with weak directives (${weakSignals.join(', ')})`,
      });
      findings.push({
        checkKey: 'header:csp:weak',
        module: 'Security Headers',
        title: 'Content-Security-Policy Contains Weak Directives',
        severity: 'Low',
        status: 'issue',
        description: `A Content-Security-Policy header is configured, but it ${weakSignals.join(' and ')}.`,
        evidence: `Content-Security-Policy: ${csp.slice(0, 320)}${csp.length > 320 ? '…' : ''}`,
        potentialImpact:
          'Permissive directives such as unsafe-inline, unsafe-eval, or wildcards reduce CSP effectiveness and may still allow injected inline scripts or dynamically evaluated code to execute.',
        recommendedRemediation:
          'Replace unsafe-inline and unsafe-eval with cryptographic nonces or SHA-256 hashes, remove wildcard origins, and add frame-ancestors \'none\' or \'self\' to prevent unauthorized embedding.',
        technicalExplanation:
          'When script-src permits unsafe-inline, browsers cannot distinguish legitimate inline scripts written by developers from malicious scripts injected by attackers.',
        whyItMatters:
          'Having a CSP is a great first step, but overly permissive rules leave the door ajar. Tightening directives turns CSP from a soft warning into a reliable browser safeguard.',
        secureConfigExample: `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{RANDOM}'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests;`,
        secureConfigLang: 'http',
        referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
      });
    } else {
      checks.push({
        module: 'Security Headers',
        name: 'Content-Security-Policy',
        outcome: 'pass',
        summary: 'Configured without common weak directives',
      });
      findings.push({
        checkKey: 'header:csp:pass',
        module: 'Security Headers',
        title: 'Content-Security-Policy Properly Configured',
        severity: 'Informational',
        status: 'pass',
        description: 'A Content-Security-Policy header is present and avoids unsafe-inline, unsafe-eval, and wildcard script sources.',
        evidence: `Content-Security-Policy: ${csp.slice(0, 320)}${csp.length > 320 ? '…' : ''}`,
        potentialImpact: 'No immediate impact identified. Helps mitigate XSS and unauthorized resource loading.',
        recommendedRemediation: 'Periodically review the policy whenever adding new third-party scripts or CDNs.',
        technicalExplanation: 'Browsers enforce the declared source allowlist for scripts, styles, and framed content.',
        whyItMatters: 'A clean CSP serves as a strong second line of defense alongside output encoding.',
        secureConfigExample: `Content-Security-Policy: default-src 'self'; script-src 'self'; frame-ancestors 'none';`,
        secureConfigLang: 'http',
      });
    }
  }

  // 2. Strict-Transport-Security
  const hsts = sanitizeHeaderDisplay(headers['strict-transport-security']).trim();
  if (!isHttps) {
    checks.push({
      module: 'Security Headers',
      name: 'Strict-Transport-Security',
      outcome: 'warning',
      summary: 'Target served over HTTP (HSTS only applies to HTTPS)',
    });
  } else if (!hsts) {
    checks.push({
      module: 'Security Headers',
      name: 'Strict-Transport-Security',
      outcome: 'warning',
      summary: 'Header is missing on HTTPS response',
    });
    findings.push({
      checkKey: 'header:hsts:missing',
      module: 'Security Headers',
      title: 'Missing Strict-Transport-Security (HSTS) Header',
      severity: 'Medium',
      status: 'issue',
      description:
        'The HTTPS response does not send a Strict-Transport-Security header to instruct browsers to always use HTTPS on future visits.',
      evidence: 'Response header "Strict-Transport-Security" was not present on an HTTPS response.',
      potentialImpact:
        'First-time or returning users typing the domain without https:// may briefly connect over unencrypted HTTP, exposing traffic to protocol downgrade or interception attacks on untrusted networks.',
      recommendedRemediation:
        'Enable HSTS on all HTTPS responses with a max-age of at least 31536000 seconds (1 year). Add includeSubDomains only after confirming every subdomain supports HTTPS.',
      technicalExplanation:
        'Once a browser receives Strict-Transport-Security over a valid HTTPS connection, it caches the policy and automatically upgrades future http:// requests to https:// before leaving the device.',
      whyItMatters:
        'Without HSTS, attackers on public Wi-Fi can try to downgrade a user’s first unencrypted connection before the server has a chance to redirect to HTTPS.',
      secureConfigExample: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`,
      secureConfigLang: 'nginx',
      referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
    });
  } else {
    const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    if (maxAge < 15768000) {
      checks.push({
        module: 'Security Headers',
        name: 'Strict-Transport-Security',
        outcome: 'warning',
        summary: `Short max-age (${maxAge}s; recommended >= 15768000s)`,
      });
      findings.push({
        checkKey: 'header:hsts:short',
        module: 'Security Headers',
        title: 'HSTS Header Has a Short max-age Duration',
        severity: 'Low',
        status: 'issue',
        description: `Strict-Transport-Security is configured with max-age=${maxAge} seconds, which is shorter than the recommended 6–12 months.`,
        evidence: `Strict-Transport-Security: ${hsts}`,
        potentialImpact:
          'Browsers forget the HTTPS-only enforcement sooner than recommended, leaving infrequent visitors vulnerable to downgrade attempts.',
        recommendedRemediation:
          'Increase max-age to at least 31536000 seconds (one year) once HTTPS reliability is verified.',
        technicalExplanation: 'The max-age directive specifies how long (in seconds) browsers should remember to enforce HTTPS.',
        whyItMatters: 'A short HSTS lifetime only protects users who return frequently.',
        secureConfigExample: `Strict-Transport-Security: max-age=31536000; includeSubDomains`,
        secureConfigLang: 'http',
      });
    } else {
      checks.push({
        module: 'Security Headers',
        name: 'Strict-Transport-Security',
        outcome: 'pass',
        summary: `Enabled with max-age=${maxAge}s`,
      });
      findings.push({
        checkKey: 'header:hsts:pass',
        module: 'Security Headers',
        title: 'Strict-Transport-Security Properly Configured',
        severity: 'Informational',
        status: 'pass',
        description: `HSTS is active with a strong max-age of ${maxAge} seconds.`,
        evidence: `Strict-Transport-Security: ${hsts}`,
        potentialImpact: 'No immediate impact identified. Protects returning browsers against SSL-stripping attacks.',
        recommendedRemediation: 'Ensure HTTPS remains valid across all covered subdomains.',
        technicalExplanation: 'Browsers automatically rewrite HTTP links to HTTPS for this origin during the max-age window.',
        whyItMatters: 'Keeps browser-to-server traffic encrypted consistently.',
        secureConfigExample: `Strict-Transport-Security: max-age=31536000; includeSubDomains`,
        secureConfigLang: 'http',
      });
    }
  }

  // 3. X-Content-Type-Options
  const xcto = sanitizeHeaderDisplay(headers['x-content-type-options']).trim().toLowerCase();
  if (xcto !== 'nosniff') {
    checks.push({
      module: 'Security Headers',
      name: 'X-Content-Type-Options',
      outcome: 'warning',
      summary: xcto ? `Unexpected value: "${xcto}"` : 'Header is missing',
    });
    findings.push({
      checkKey: 'header:xcto:missing',
      module: 'Security Headers',
      title: 'Missing or Weak X-Content-Type-Options Header',
      severity: 'Low',
      status: 'issue',
      description:
        'The response does not set X-Content-Type-Options to "nosniff".',
      evidence: xcto
        ? `X-Content-Type-Options: ${xcto}`
        : 'Response header "X-Content-Type-Options" was not present.',
      potentialImpact:
        'Some browsers may attempt MIME-type sniffing, treating an uploaded text or image file as executable JavaScript or HTML if its content resembles code.',
      recommendedRemediation:
        'Add the header X-Content-Type-Options: nosniff on all HTTP responses and ensure Content-Type headers accurately match each file served.',
      technicalExplanation:
        'MIME sniffing lets browsers guess content types. The nosniff token forces strict adherence to the server-declared Content-Type header.',
      whyItMatters:
        'It is a simple one-line safeguard that prevents uploaded user files from accidentally executing as web scripts.',
      secureConfigExample: `add_header X-Content-Type-Options "nosniff" always;`,
      secureConfigLang: 'nginx',
      referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options',
    });
  } else {
    checks.push({
      module: 'Security Headers',
      name: 'X-Content-Type-Options',
      outcome: 'pass',
      summary: 'Set to nosniff',
    });
  }

  // 4. X-Frame-Options (also consider CSP frame-ancestors)
  const xfo = sanitizeHeaderDisplay(headers['x-frame-options']).trim();
  const hasFrameAncestors = /frame-ancestors/i.test(csp);
  if (!xfo && !hasFrameAncestors) {
    checks.push({
      module: 'Security Headers',
      name: 'X-Frame-Options',
      outcome: 'warning',
      summary: 'Neither X-Frame-Options nor CSP frame-ancestors present',
    });
    findings.push({
      checkKey: 'header:xfo:missing',
      module: 'Security Headers',
      title: 'Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)',
      severity: 'Low',
      status: 'issue',
      description:
        'Neither X-Frame-Options nor a CSP frame-ancestors directive was found in the response headers.',
      evidence: 'Headers "X-Frame-Options" and CSP "frame-ancestors" were both absent.',
      potentialImpact:
        'An attacker could embed this application inside an invisible iframe on a malicious site and trick authenticated users into clicking sensitive buttons (clickjacking).',
      recommendedRemediation:
        'Send X-Frame-Options: DENY (or SAMEORIGIN if internal framing is required) and include frame-ancestors \'none\' (or \'self\') inside Content-Security-Policy.',
      technicalExplanation:
        'X-Frame-Options is a legacy clickjacking defense supported universally; CSP frame-ancestors is the modern replacement with finer origin control.',
      whyItMatters:
        'Without framing restrictions, malicious pages can disguise your site’s real buttons behind deceptive overlays.',
      secureConfigExample: `add_header X-Frame-Options "DENY" always;\nadd_header Content-Security-Policy "frame-ancestors 'none';" always;`,
      secureConfigLang: 'nginx',
      referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options',
    });
  } else {
    checks.push({
      module: 'Security Headers',
      name: 'X-Frame-Options',
      outcome: 'pass',
      summary: xfo ? `Set to ${xfo}` : 'Protected via CSP frame-ancestors',
    });
  }

  // 5. Referrer-Policy
  const referrerPolicy = sanitizeHeaderDisplay(headers['referrer-policy']).trim().toLowerCase();
  const weakReferrer = ['unsafe-url', 'no-referrer-when-downgrade'].includes(referrerPolicy);
  if (!referrerPolicy || weakReferrer) {
    checks.push({
      module: 'Security Headers',
      name: 'Referrer-Policy',
      outcome: 'warning',
      summary: referrerPolicy ? `Permissive policy: "${referrerPolicy}"` : 'Header is missing',
    });
    findings.push({
      checkKey: 'header:referrer:missing',
      module: 'Security Headers',
      title: referrerPolicy ? 'Permissive Referrer-Policy Configuration' : 'Missing Referrer-Policy Header',
      severity: 'Low',
      status: 'issue',
      description: referrerPolicy
        ? `Referrer-Policy is set to "${referrerPolicy}", which can transmit full URLs (including query strings) to external sites.`
        : 'The HTTP response does not define an explicit Referrer-Policy header.',
      evidence: referrerPolicy
        ? `Referrer-Policy: ${referrerPolicy}`
        : 'Response header "Referrer-Policy" was not present.',
      potentialImpact:
        'Full page URLs containing search queries, invite tokens, or internal resource IDs may leak in the HTTP Referer header when users click links to third-party websites.',
      recommendedRemediation:
        'Set Referrer-Policy to strict-origin-when-cross-origin or no-referrer depending on analytics needs.',
      technicalExplanation:
        'strict-origin-when-cross-origin sends the full URL for same-origin requests, only the origin for cross-origin HTTPS requests, and nothing when downgrading from HTTPS to HTTP.',
      whyItMatters:
        'Even if a URL has no passwords, paths and query parameters often reveal private user actions or internal app structure.',
      secureConfigExample: `add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
      secureConfigLang: 'nginx',
      referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy',
    });
  } else {
    checks.push({
      module: 'Security Headers',
      name: 'Referrer-Policy',
      outcome: 'pass',
      summary: `Set to ${referrerPolicy}`,
    });
  }

  // 6. Permissions-Policy
  const permissionsPolicy = sanitizeHeaderDisplay(headers['permissions-policy']).trim();
  if (!permissionsPolicy) {
    checks.push({
      module: 'Security Headers',
      name: 'Permissions-Policy',
      outcome: 'info',
      summary: 'Header is not configured',
    });
    findings.push({
      checkKey: 'header:permissions:missing',
      module: 'Security Headers',
      title: 'Missing Permissions-Policy Header',
      severity: 'Informational',
      status: 'issue',
      description:
        'The response does not include a Permissions-Policy header to disable unused browser APIs such as camera, microphone, or geolocation.',
      evidence: 'Response header "Permissions-Policy" was not present.',
      potentialImpact:
        'Third-party embedded frames or compromised scripts may request access to browser hardware features that the site does not actually need.',
      recommendedRemediation:
        'Explicitly deny unused browser capabilities using Permissions-Policy (for example camera=(), microphone=(), geolocation=()).',
      technicalExplanation:
        'Permissions-Policy replaced Feature-Policy and lets sites opt out of powerful browser features at the origin and iframe level.',
      whyItMatters:
        'Disabling unused features reduces the attack surface if an external widget or library behaves unexpectedly.',
      secureConfigExample: `add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;`,
      secureConfigLang: 'nginx',
      referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy',
    });
  } else {
    checks.push({
      module: 'Security Headers',
      name: 'Permissions-Policy',
      outcome: 'pass',
      summary: 'Configured',
    });
  }

  return { findings, checks };
}
