import net from 'node:net';
import tls from 'node:tls';
import type { FindingInput } from '../types.ts';
import type { ValidatedTarget } from '../safety.ts';
import type { ModuleScanResult } from './headerScanner.ts';

interface TlsInspectionData {
  protocol: string | null;
  cipherName: string | null;
  authorized: boolean;
  authorizationError: string | null;
  subjectCN: string | null;
  issuerCN: string | null;
  issuerOrg: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysUntilExpiry: number | null;
  hostnameMatches: boolean;
}

function inspectTlsHandshake(target: ValidatedTarget, timeoutMs: number): Promise<TlsInspectionData> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: target.resolvedAddress,
      port: target.port,
      servername: net.isIP(target.hostname) === 0 ? target.hostname : undefined,
      rejectUnauthorized: false, // Safe non-destructive handshake read so we can report expired/self-signed certs accurately
      timeout: timeoutMs,
    });

    let settled = false;
    const finish = (err: Error | null, data?: TlsInspectionData) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve(data!);
    };

    socket.once('secureConnect', () => {
      try {
        const cert = socket.getPeerCertificate(false);
        const protocol = socket.getProtocol() ?? null;
        const cipher = socket.getCipher();
        const authorized = socket.authorized;
        const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;

        let daysUntilExpiry: number | null = null;
        if (cert && cert.valid_to) {
          const expiryMs = Date.parse(cert.valid_to);
          if (!Number.isNaN(expiryMs)) {
            daysUntilExpiry = Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
          }
        }

        let hostnameMatches = false;
        if (cert && Object.keys(cert).length > 0 && net.isIP(target.hostname) === 0) {
          const identityErr = tls.checkServerIdentity(target.hostname, cert);
          hostnameMatches = identityErr === undefined;
        } else if (net.isIP(target.hostname) !== 0 && cert && Object.keys(cert).length > 0) {
          hostnameMatches = authorized;
        }

        const formatDnField = (val: unknown): string | null => {
          if (!val) return null;
          return Array.isArray(val) ? val.join(', ') : String(val);
        };

        finish(null, {
          protocol,
          cipherName: cipher?.name ?? null,
          authorized,
          authorizationError,
          subjectCN: formatDnField(cert?.subject?.CN),
          issuerCN: formatDnField(cert?.issuer?.CN),
          issuerOrg: formatDnField(cert?.issuer?.O),
          validFrom: cert?.valid_from ?? null,
          validTo: cert?.valid_to ?? null,
          daysUntilExpiry,
          hostnameMatches,
        });
      } catch (e) {
        finish(e instanceof Error ? e : new Error('Failed to parse TLS certificate'));
      }
    });

    socket.once('timeout', () => {
      finish(new Error(`TLS handshake timed out after ${timeoutMs}ms`));
    });

    socket.once('error', (err) => {
      finish(err);
    });
  });
}

export async function runTlsScanner(
  target: ValidatedTarget,
  timeoutMs: number
): Promise<ModuleScanResult> {
  const findings: FindingInput[] = [];
  const checks: ModuleScanResult['checks'] = [];

  if (target.url.protocol !== 'https:') {
    checks.push({
      module: 'TLS Configuration',
      name: 'HTTPS Transport',
      outcome: 'fail',
      summary: 'Target uses unencrypted HTTP',
    });
    findings.push({
      checkKey: 'tls:no-https',
      module: 'TLS Configuration',
      title: 'Target Does Not Use HTTPS Encryption',
      severity: 'High',
      status: 'issue',
      description:
        'The assessed URL uses plain HTTP rather than HTTPS, meaning data sent between the browser and server is not encrypted in transit.',
      evidence: `Target scheme: ${target.url.protocol} on port ${target.port}`,
      potentialImpact:
        'Credentials, session cookies, form submissions, and page contents can be intercepted or tampered with by anyone able to observe the network path.',
      recommendedRemediation:
        'Obtain a trusted TLS certificate (for example via Let’s Encrypt), configure HTTPS on port 443, permanently redirect HTTP requests to HTTPS, and enable HSTS.',
      technicalExplanation:
        'TLS (Transport Layer Security) authenticates the server via a signed certificate and encrypts all HTTP headers and bodies.',
      whyItMatters:
        'Without HTTPS, even the strongest passwords and security headers are exposed in plaintext on public or shared networks.',
      secureConfigExample: `server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}`,
      secureConfigLang: 'nginx',
      referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security',
    });
    return { findings, checks };
  }

  let data: TlsInspectionData;
  try {
    data = await inspectTlsHandshake(target, timeoutMs);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'TLS handshake error';
    checks.push({
      module: 'TLS Configuration',
      name: 'TLS Handshake',
      outcome: 'warning',
      summary: message,
    });
    findings.push({
      checkKey: 'tls:handshake-failed',
      module: 'TLS Configuration',
      title: 'Unable to Complete Non-Destructive TLS Inspection',
      severity: 'Medium',
      status: 'issue',
      description: `SafeLab could not complete a standard TLS handshake with ${target.hostname}:${target.port}.`,
      evidence: message,
      potentialImpact:
        'Clients may experience connection failures or downgraded security if the TLS listener is misconfigured or unreachable.',
      recommendedRemediation:
        'Verify that port 443 accepts standard TLS 1.2/1.3 handshakes and presents a complete certificate chain.',
      technicalExplanation: 'A TLS handshake negotiates protocol version, cipher suite, and server certificate identity.',
      whyItMatters: 'Checking handshake reliability confirms real browsers can connect cleanly without warnings.',
      secureConfigExample: `ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;`,
      secureConfigLang: 'nginx',
    });
    return { findings, checks };
  }

  const issuerLabel = [data.issuerOrg, data.issuerCN].filter(Boolean).join(' — ') || 'Unknown issuer';

  // 1. Certificate trust & validity
  if (!data.authorized) {
    checks.push({
      module: 'TLS Configuration',
      name: 'Certificate Trust',
      outcome: 'fail',
      summary: data.authorizationError ?? 'Untrusted certificate chain',
    });
    findings.push({
      checkKey: 'tls:cert-untrusted',
      module: 'TLS Configuration',
      title: 'TLS Certificate Failed Standard Trust Validation',
      severity: 'Critical',
      status: 'issue',
      description: `The server certificate was rejected during standard trust verification (${data.authorizationError ?? 'untrusted chain'}).`,
      evidence: `Issuer: ${issuerLabel} | Subject CN: ${data.subjectCN ?? 'n/a'} | Error: ${data.authorizationError ?? 'unknown'}`,
      potentialImpact:
        'Browsers show severe security warnings, and attackers could substitute spoofed certificates without users noticing the difference.',
      recommendedRemediation:
        'Install a certificate signed by a publicly trusted Certificate Authority (such as Let’s Encrypt) and include all required intermediate certificates.',
      technicalExplanation:
        'Clients verify that the certificate chain leads to a trusted root CA, is within its validity dates, and matches the requested hostname.',
      whyItMatters:
        'Encryption without verified identity still allows man-in-the-middle interception because the client cannot confirm who holds the private key.',
      secureConfigExample: `ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;`,
      secureConfigLang: 'nginx',
    });
  } else {
    checks.push({
      module: 'TLS Configuration',
      name: 'Certificate Trust',
      outcome: 'pass',
      summary: `Valid chain issued by ${issuerLabel}`,
    });
  }

  // 2. Hostname match
  if (!data.hostnameMatches) {
    checks.push({
      module: 'TLS Configuration',
      name: 'Hostname Matching',
      outcome: 'fail',
      summary: `Certificate does not match "${target.hostname}"`,
    });
    findings.push({
      checkKey: 'tls:hostname-mismatch',
      module: 'TLS Configuration',
      title: 'TLS Certificate Hostname Mismatch',
      severity: 'Critical',
      status: 'issue',
      description: `The presented certificate does not match the hostname "${target.hostname}".`,
      evidence: `Requested Host: ${target.hostname} | Certificate CN: ${data.subjectCN ?? 'n/a'}`,
      potentialImpact:
        'Modern browsers block access with a certificate mismatch warning because the identity cannot be verified for this domain.',
      recommendedRemediation:
        'Issue a certificate whose Subject Alternative Name (SAN) list explicitly includes this exact hostname.',
      technicalExplanation: 'TLS clients check the certificate SAN extension against the DNS name in the browser address bar.',
      whyItMatters: 'Hostname verification stops an attacker from reusing a valid certificate from another domain to impersonate yours.',
      secureConfigExample: `# Include domain in SAN when requesting certificate:\ncertbot certonly --nginx -d ${target.hostname}`,
      secureConfigLang: 'bash',
    });
  } else {
    checks.push({
      module: 'TLS Configuration',
      name: 'Hostname Matching',
      outcome: 'pass',
      summary: `Matches ${target.hostname}`,
    });
  }

  // 3. Expiration check
  if (data.daysUntilExpiry !== null) {
    if (data.daysUntilExpiry < 0) {
      checks.push({
        module: 'TLS Configuration',
        name: 'Certificate Expiration',
        outcome: 'fail',
        summary: `Expired ${Math.abs(data.daysUntilExpiry)} day(s) ago`,
      });
      findings.push({
        checkKey: 'tls:cert-expired',
        module: 'TLS Configuration',
        title: 'TLS Certificate Has Expired',
        severity: 'Critical',
        status: 'issue',
        description: `The TLS certificate expired on ${data.validTo}.`,
        evidence: `Valid To: ${data.validTo} (${data.daysUntilExpiry} days remaining)`,
        potentialImpact:
          'Users encounter hard browser errors and API clients fail TLS validation, causing outages and tempting users to bypass security warnings.',
        recommendedRemediation:
          'Renew the certificate immediately and configure automated renewal with monitoring at least 30 days prior to expiration.',
        technicalExplanation: 'Certificates carry strict notBefore/notAfter timestamps to limit key exposure over time.',
        whyItMatters: 'Expired certificates disrupt trust and availability instantly for every visitor.',
        secureConfigExample: `# Automate renewal via certbot timer:\nsudo systemctl enable --now certbot.timer`,
        secureConfigLang: 'bash',
      });
    } else if (data.daysUntilExpiry <= 30) {
      checks.push({
        module: 'TLS Configuration',
        name: 'Certificate Expiration',
        outcome: 'warning',
        summary: `Expires soon (${data.daysUntilExpiry} days left)`,
      });
      findings.push({
        checkKey: 'tls:cert-expiring-soon',
        module: 'TLS Configuration',
        title: 'TLS Certificate Expiring Within 30 Days',
        severity: 'Medium',
        status: 'issue',
        description: `The TLS certificate expires in ${data.daysUntilExpiry} day(s) (${data.validTo}).`,
        evidence: `Valid To: ${data.validTo} | Issuer: ${issuerLabel}`,
        potentialImpact: 'If renewal fails silently, visitors will soon encounter certificate expiration warnings.',
        recommendedRemediation: 'Trigger certificate renewal now and verify automated renewal jobs succeed cleanly.',
        technicalExplanation: 'Short renewal windows prevent last-minute outages when DNS or ACME checks encounter transient errors.',
        whyItMatters: 'Renewing early gives administrators comfortable time to troubleshoot issues.',
        secureConfigExample: `sudo certbot renew --dry-run`,
        secureConfigLang: 'bash',
      });
    } else {
      checks.push({
        module: 'TLS Configuration',
        name: 'Certificate Expiration',
        outcome: 'pass',
        summary: `Valid for ${data.daysUntilExpiry} more days`,
      });
    }
  }

  // 4. TLS protocol version
  const protocol = data.protocol ?? 'Unknown';
  const isDeprecatedProtocol = protocol === 'TLSv1' || protocol === 'TLSv1.1' || protocol.startsWith('SSL');
  if (isDeprecatedProtocol) {
    checks.push({
      module: 'TLS Configuration',
      name: 'Protocol Version',
      outcome: 'fail',
      summary: `Deprecated protocol negotiated: ${protocol}`,
    });
    findings.push({
      checkKey: 'tls:protocol-deprecated',
      module: 'TLS Configuration',
      title: `Deprecated TLS Protocol Negotiated (${protocol})`,
      severity: 'High',
      status: 'issue',
      description: `The server negotiated ${protocol}, which is formally deprecated due to known cryptographic weaknesses.`,
      evidence: `Negotiated protocol: ${protocol} | Cipher: ${data.cipherName ?? 'n/a'}`,
      potentialImpact:
        'Older TLS versions contain weak cipher suites and downgrade flaws that weaken confidentiality.',
      recommendedRemediation:
        'Disable SSLv3, TLS 1.0, and TLS 1.1 on the web server or load balancer and allow only TLS 1.2 and TLS 1.3.',
      technicalExplanation: 'TLS 1.3 removes legacy key exchange mechanisms and encrypts more of the handshake.',
      whyItMatters: 'Restricting connections to modern TLS keeps encrypted channels strong and compliant with browser standards.',
      secureConfigExample: `ssl_protocols TLSv1.2 TLSv1.3;`,
      secureConfigLang: 'nginx',
    });
  } else {
    checks.push({
      module: 'TLS Configuration',
      name: 'Protocol Version',
      outcome: 'pass',
      summary: `${protocol}${data.cipherName ? ` (${data.cipherName})` : ''}`,
    });
    findings.push({
      checkKey: 'tls:summary-pass',
      module: 'TLS Configuration',
      title: `Modern TLS Protocol Negotiated (${protocol})`,
      severity: 'Informational',
      status: 'pass',
      description: `The target negotiated ${protocol} using ${data.cipherName ?? 'a standard cipher suite'}.`,
      evidence: `Protocol: ${protocol} | Cipher: ${data.cipherName ?? 'n/a'} | Issuer: ${issuerLabel} | Valid To: ${data.validTo ?? 'n/a'}`,
      potentialImpact: 'No deprecated protocol weakness detected during the standard handshake.',
      recommendedRemediation: 'Continue monitoring certificate expiry and keep server TLS libraries patched.',
      technicalExplanation: 'TLS 1.2 and TLS 1.3 provide strong authenticated encryption when paired with modern ciphers.',
      whyItMatters: 'Confirming both certificate trust and protocol version completes the transport security baseline.',
      secureConfigExample: `ssl_protocols TLSv1.2 TLSv1.3;`,
      secureConfigLang: 'nginx',
    });
  }

  return { findings, checks };
}
