import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

export const DEFAULT_TIMEOUT_MS = 6000;
export const MAX_TIMEOUT_MS = 10000;
export const MIN_TIMEOUT_MS = 2000;
export const MAX_REDIRECTS = 5;
export const MAX_RESPONSE_BYTES = 256 * 1024; // 256 KB strict safety cap
export const USER_AGENT = 'SafeLab-Security-Scanner/1.0 (Authorized Educational Assessment)';

export interface ValidatedTarget {
  url: URL;
  normalizedUrl: string;
  hostname: string;
  port: number;
  resolvedAddress: string;
  resolvedFamily: 4 | 6;
}

export interface SafeHttpResponse {
  url: string;
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  rawSetCookies: string[];
  body: string;
  truncated: boolean;
  responseTimeMs: number;
  redirectCount: number;
  redirectChain: string[];
}

export class SafetyValidationError extends Error {
  public readonly code: string;
  constructor(message: string, code = 'SAFETY_ERROR') {
    super(message);
    this.name = 'SafetyValidationError';
    this.code = code;
  }
}

// Simple in-memory rate limiter for starting scans per client IP
const lastScanTimestamps = new Map<string, number>();
const SCAN_COOLDOWN_MS = 2500;

export function checkScanRateLimit(clientKey: string): { allowed: boolean; retryAfterMs: number } {
  const now = Date.now();
  const last = lastScanTimestamps.get(clientKey) ?? 0;
  const elapsed = now - last;
  if (elapsed < SCAN_COOLDOWN_MS) {
    return { allowed: false, retryAfterMs: SCAN_COOLDOWN_MS - elapsed };
  }
  lastScanTimestamps.set(clientKey, now);
  return { allowed: true, retryAfterMs: 0 };
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidrV4(ip: string, base: string, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

export function classifyIpAddress(rawIp: string): {
  blockedByDefault: boolean;
  isLoopback: boolean;
  isMetadata: boolean;
  reason: string;
} {
  let ip = rawIp.trim().toLowerCase();

  // Handle IPv4-mapped IPv6 addresses such as ::ffff:127.0.0.1
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) {
      ip = mapped;
    }
  }

  const version = net.isIP(ip);
  if (version === 4) {
    if (inCidrV4(ip, '169.254.0.0', 16)) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: true, reason: 'link-local or cloud metadata address' };
    }
    if (inCidrV4(ip, '127.0.0.0', 8)) {
      return { blockedByDefault: true, isLoopback: true, isMetadata: false, reason: 'loopback address (127.0.0.0/8)' };
    }
    if (inCidrV4(ip, '10.0.0.0', 8)) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'private RFC 1918 network (10.0.0.0/8)' };
    }
    if (inCidrV4(ip, '172.16.0.0', 12)) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'private RFC 1918 network (172.16.0.0/12)' };
    }
    if (inCidrV4(ip, '192.168.0.0', 16)) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'private RFC 1918 network (192.168.0.0/16)' };
    }
    if (inCidrV4(ip, '100.64.0.0', 10)) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'shared carrier-grade NAT address (100.64.0.0/10)' };
    }
    if (inCidrV4(ip, '0.0.0.0', 8)) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'unspecified network address (0.0.0.0/8)' };
    }
    if (inCidrV4(ip, '224.0.0.0', 4) || inCidrV4(ip, '240.0.0.0', 4)) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'multicast or reserved address range' };
    }
    return { blockedByDefault: false, isLoopback: false, isMetadata: false, reason: 'public IPv4 address' };
  }

  if (version === 6) {
    if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') {
      return { blockedByDefault: true, isLoopback: true, isMetadata: false, reason: 'IPv6 loopback address (::1)' };
    }
    if (ip === '::' || ip === '0:0:0:0:0:0:0:0') {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'IPv6 unspecified address' };
    }
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: true, reason: 'IPv6 link-local address (fe80::/10)' };
    }
    if (ip.startsWith('fc') || ip.startsWith('fd')) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'IPv6 unique local private address (fc00::/7)' };
    }
    if (ip.startsWith('ff')) {
      return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'IPv6 multicast address' };
    }
    return { blockedByDefault: false, isLoopback: false, isMetadata: false, reason: 'public IPv6 address' };
  }

  return { blockedByDefault: true, isLoopback: false, isMetadata: false, reason: 'unrecognized IP format' };
}

export function normalizeUrlInput(rawInput: string): URL {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new SafetyValidationError('Please enter a target URL.', 'EMPTY_URL');
  }
  if (trimmed.length > 2048) {
    throw new SafetyValidationError('Target URL exceeds maximum allowed length (2048 characters).', 'URL_TOO_LONG');
  }

  // Require explicit HTTP/HTTPS scheme so users are clear about protocol tested
  if (!/^https?:\/\//i.test(trimmed)) {
    throw new SafetyValidationError(
      'URL must start with http:// or https:// (other schemes are rejected).',
      'INVALID_SCHEME'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SafetyValidationError('Please enter a valid HTTP or HTTPS URL.', 'MALFORMED_URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SafetyValidationError('Only http:// and https:// protocols are permitted.', 'INVALID_SCHEME');
  }

  if (parsed.username || parsed.password) {
    throw new SafetyValidationError('URLs containing embedded credentials are not permitted.', 'EMBEDDED_CREDENTIALS');
  }

  if (!parsed.hostname) {
    throw new SafetyValidationError('URL must include a valid hostname.', 'MISSING_HOSTNAME');
  }

  // Strip fragment so requests remain deterministic
  parsed.hash = '';
  return parsed;
}

export async function validateAndResolveTarget(
  rawUrl: string,
  allowLocalLab: boolean
): Promise<ValidatedTarget> {
  const url = normalizeUrlInput(rawUrl);
  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new SafetyValidationError('URL contains an invalid TCP port number.', 'INVALID_PORT');
  }

  const isLocalHostname =
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal');

  if (isLocalHostname && !allowLocalLab) {
    throw new SafetyValidationError(
      `Targeting "${hostname}" is blocked by default. Enable Local Lab Mode explicitly if you are assessing your own local test server.`,
      'LOCAL_TARGET_BLOCKED'
    );
  }

  let addresses: dns.LookupAddress[];
  if (net.isIP(hostname) !== 0) {
    addresses = [{ address: hostname, family: net.isIP(hostname) === 6 ? 6 : 4 }];
  } else {
    try {
      addresses = await dns.promises.lookup(hostname, { all: true, verbatim: false });
    } catch {
      throw new SafetyValidationError(
        `Could not resolve hostname "${hostname}". Verify the domain exists and is spelled correctly.`,
        'DNS_RESOLUTION_FAILED'
      );
    }
  }

  if (!addresses || addresses.length === 0) {
    throw new SafetyValidationError(`Hostname "${hostname}" did not resolve to any IP address.`, 'DNS_EMPTY');
  }

  // Every resolved address must pass safety checks to defend against DNS rebinding / dual-record bypasses
  for (const entry of addresses) {
    const check = classifyIpAddress(entry.address);
    if (check.isMetadata) {
      throw new SafetyValidationError(
        `Blocked target: "${hostname}" resolves to a ${check.reason}, which is always prohibited.`,
        'METADATA_BLOCKED'
      );
    }
    if (check.blockedByDefault) {
      if (!(allowLocalLab && check.isLoopback)) {
        throw new SafetyValidationError(
          `Blocked target: "${hostname}" resolves to a ${check.reason}. Private and internal networks are restricted${check.isLoopback ? ' unless Local Lab Mode is enabled' : ''}.`,
          'PRIVATE_IP_BLOCKED'
        );
      }
    }
  }

  // Prefer IPv4 when available for predictable container egress
  const preferred = addresses.find((a) => a.family === 4) ?? addresses[0];
  return {
    url,
    normalizedUrl: url.toString(),
    hostname,
    port,
    resolvedAddress: preferred.address,
    resolvedFamily: preferred.family === 6 ? 6 : 4,
  };
}

function singleSafeRequest(
  target: ValidatedTarget,
  method: 'GET' | 'HEAD',
  timeoutMs: number
): Promise<Omit<SafeHttpResponse, 'redirectCount' | 'redirectChain'>> {
  return new Promise((resolve, reject) => {
    const startTime = Date.now();
    const isHttps = target.url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const pathWithQuery = `${target.url.pathname || '/'}${target.url.search || ''}`;

    const requestOptions: https.RequestOptions = {
      protocol: target.url.protocol,
      hostname: target.hostname,
      port: target.port,
      path: pathWithQuery,
      method,
      timeout: timeoutMs,
      // Pin DNS resolution to the pre-validated IP address to prevent DNS rebinding
      lookup: (_host, _opts, cb) => {
        cb(null, target.resolvedAddress, target.resolvedFamily);
      },
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        Connection: 'close',
      },
    };

    if (isHttps) {
      requestOptions.servername = net.isIP(target.hostname) === 0 ? target.hostname : undefined;
      // Allow handshake inspection even when self-signed so TLS module can report accurately
      requestOptions.rejectUnauthorized = true;
    }

    let settled = false;
    const req = transport.request(requestOptions, (res) => {
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let truncated = false;

      res.on('data', (chunk: Buffer) => {
        if (settled) return;
        totalBytes += chunk.length;
        if (totalBytes > MAX_RESPONSE_BYTES) {
          const allowed = chunk.subarray(0, Math.max(0, MAX_RESPONSE_BYTES - (totalBytes - chunk.length)));
          if (allowed.length > 0) chunks.push(allowed);
          truncated = true;
          res.destroy();
          settled = true;
          resolve({
            url: target.normalizedUrl,
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            rawSetCookies: Array.isArray(res.headers['set-cookie'])
              ? res.headers['set-cookie']
              : res.headers['set-cookie']
              ? [res.headers['set-cookie']]
              : [],
            body: Buffer.concat(chunks).toString('utf8'),
            truncated,
            responseTimeMs: Date.now() - startTime,
          });
          return;
        }
        chunks.push(chunk);
      });

      res.on('end', () => {
        if (settled) return;
        settled = true;
        resolve({
          url: target.normalizedUrl,
          statusCode: res.statusCode ?? 0,
          headers: res.headers,
          rawSetCookies: Array.isArray(res.headers['set-cookie'])
            ? res.headers['set-cookie']
            : res.headers['set-cookie']
            ? [res.headers['set-cookie']]
            : [],
          body: Buffer.concat(chunks).toString('utf8'),
          truncated,
          responseTimeMs: Date.now() - startTime,
        });
      });

      res.on('error', (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });

    req.end();
  });
}

export async function safeFetchUrl(
  rawUrl: string,
  options: {
    allowLocalLab: boolean;
    timeoutMs?: number;
    followRedirects?: boolean;
    method?: 'GET' | 'HEAD';
  }
): Promise<SafeHttpResponse> {
  const timeoutMs = Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, options.timeoutMs ?? DEFAULT_TIMEOUT_MS));
  const followRedirects = options.followRedirects ?? true;
  const method = options.method ?? 'GET';

  let currentUrl = rawUrl;
  const redirectChain: string[] = [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const validated = await validateAndResolveTarget(currentUrl, options.allowLocalLab);
    let response: Omit<SafeHttpResponse, 'redirectCount' | 'redirectChain'>;

    try {
      response = await singleSafeRequest(validated, method, timeoutMs);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Network connection failed';
      throw new SafetyValidationError(`Connection to ${validated.hostname} failed: ${msg}`, 'CONNECTION_FAILED');
    }

    const isRedirect =
      followRedirects &&
      [301, 302, 303, 307, 308].includes(response.statusCode) &&
      typeof response.headers.location === 'string' &&
      response.headers.location.trim().length > 0;

    if (!isRedirect) {
      return {
        ...response,
        redirectCount: redirectChain.length,
        redirectChain,
      };
    }

    if (hop === MAX_REDIRECTS) {
      throw new SafetyValidationError(
        `Exceeded maximum redirect limit (${MAX_REDIRECTS} hops).`,
        'TOO_MANY_REDIRECTS'
      );
    }

    let nextUrl: string;
    try {
      nextUrl = new URL(response.headers.location!.trim(), validated.normalizedUrl).toString();
    } catch {
      throw new SafetyValidationError('Target returned a malformed redirect Location header.', 'INVALID_REDIRECT');
    }

    redirectChain.push(validated.normalizedUrl);
    currentUrl = nextUrl;
  }

  throw new SafetyValidationError('Redirect validation loop exited unexpectedly.', 'REDIRECT_ERROR');
}

export function sanitizeHeaderDisplay(val: string | string[] | undefined): string {
  if (val === undefined) return '';
  return Array.isArray(val) ? val.join('; ') : val;
}
