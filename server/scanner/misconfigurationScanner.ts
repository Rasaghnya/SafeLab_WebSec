import type { FindingInput } from '../types.ts';
import { safeFetchUrl, sanitizeHeaderDisplay, sleep, type SafeHttpResponse } from '../safety.ts';
import type { ModuleScanResult } from './headerScanner.ts';

const VERSION_DISCLOSURE_HEADERS = [
  { key: 'server', label: 'Server' },
  { key: 'x-powered-by', label: 'X-Powered-By' },
  { key: 'x-aspnet-version', label: 'X-AspNet-Version' },
  { key: 'x-aspnetmvc-version', label: 'X-AspNetMvc-Version' },
];

export async function runMisconfigurationScanner(
  baseResponse: SafeHttpResponse,
  options: { allowLocalLab: boolean; timeoutMs: number }
): Promise<ModuleScanResult> {
  const findings: FindingInput[] = [];
  const checks: ModuleScanResult['checks'] = [];
  const origin = new URL(baseResponse.url).origin;

  // 1. Exposed server/technology headers
  const disclosedHeaders: string[] = [];
  for (const h of VERSION_DISCLOSURE_HEADERS) {
    const val = sanitizeHeaderDisplay(baseResponse.headers[h.key]).trim();
    if (val) {
      disclosedHeaders.push(`${h.label}: ${val}`);
    }
  }

  const hasDetailedVersion = disclosedHeaders.some((entry) => /\d+\.\d+/.test(entry));
  if (disclosedHeaders.length > 0) {
    checks.push({
      module: 'Common Misconfigurations',
      name: 'Server & Technology Headers',
      outcome: hasDetailedVersion ? 'warning' : 'info',
      summary: disclosedHeaders.join(' | ').slice(0, 140),
    });
    findings.push({
      checkKey: 'misconfig:server-headers',
      module: 'Common Misconfigurations',
      title: hasDetailedVersion
        ? 'Detailed Server or Framework Version Disclosed'
        : 'Server or Technology Header Exposed',
      severity: hasDetailedVersion ? 'Low' : 'Informational',
      status: 'issue',
      description:
        'The HTTP response advertises web server or runtime framework headers that reveal software stack details.',
      evidence: disclosedHeaders.join('\n'),
      potentialImpact:
        'While header disclosure alone is not directly exploitable, detailed version strings make it easier for attackers to fingerprint the stack and search for known unpatched vulnerabilities.',
      recommendedRemediation:
        'Disable verbose version tokens in your server configuration (for example server_tokens off in Nginx, ServerTokens Prod in Apache, and removing X-Powered-By in Express/Django middleware).',
      technicalExplanation:
        'Many web servers send identifying banners by default. Minimizing banner verbosity follows the principle of reducing unnecessary information exposure.',
      whyItMatters:
        'Keeping software patched is the primary defense, and hiding exact version numbers avoids handing automated scanners a shortcut.',
      secureConfigExample: `# Nginx\nserver_tokens off;\n\n# Express\napp.disable('x-powered-by');`,
      secureConfigLang: 'nginx',
    });
  } else {
    checks.push({
      module: 'Common Misconfigurations',
      name: 'Server & Technology Headers',
      outcome: 'pass',
      summary: 'No verbose technology headers disclosed',
    });
  }

  // 2. robots.txt presence check (informational only)
  try {
    const robots = await safeFetchUrl(`${origin}/robots.txt`, {
      allowLocalLab: options.allowLocalLab,
      timeoutMs: Math.min(options.timeoutMs, 4000),
      followRedirects: false,
      method: 'GET',
    });
    const isText = /text\/plain/i.test(String(robots.headers['content-type'] ?? ''));
    if (robots.statusCode === 200 && (isText || /user-agent:/i.test(robots.body.slice(0, 1000)))) {
      const disallowCount = (robots.body.match(/^\s*disallow\s*:\s*\S+/gim) ?? []).length;
      checks.push({
        module: 'Common Misconfigurations',
        name: 'robots.txt',
        outcome: 'info',
        summary: `Accessible (HTTP 200, ${disallowCount} Disallow rule(s))`,
      });
      findings.push({
        checkKey: 'misconfig:robots-txt',
        module: 'Common Misconfigurations',
        title: 'Public robots.txt File Detected',
        severity: 'Informational',
        status: 'issue',
        description: `A publicly accessible robots.txt file was found with ${disallowCount} Disallow directive(s).`,
        evidence: `GET /robots.txt returned HTTP ${robots.statusCode} (${disallowCount} Disallow rules observed; content not archived).`,
        potentialImpact:
          'robots.txt is a standard crawler hint and is completely public. Listing secret admin paths or backup URLs inside Disallow entries unintentionally documents them for anyone looking.',
        recommendedRemediation:
          'Use robots.txt only to manage search engine indexing. Never rely on it for access control, and avoid listing sensitive internal routes inside it.',
        technicalExplanation:
          'Well-behaved search crawlers obey robots.txt, but attackers often read it first to see which paths developers asked bots to skip.',
        whyItMatters:
          'Security comes from authentication and authorization on the server — never from hiding URLs in robots.txt.',
        secureConfigExample: `User-agent: *\nAllow: /\n# Protect admin paths with authentication, not robots.txt`,
        secureConfigLang: 'text',
      });
    } else {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'robots.txt',
        outcome: 'pass',
        summary: `HTTP ${robots.statusCode} (not publicly exposed)`,
      });
    }
  } catch {
    checks.push({
      module: 'Common Misconfigurations',
      name: 'robots.txt',
      outcome: 'info',
      summary: 'Check skipped (unreachable or timed out)',
    });
  }

  await sleep(120);

  // 3. sitemap.xml presence check (informational)
  try {
    const sitemap = await safeFetchUrl(`${origin}/sitemap.xml`, {
      allowLocalLab: options.allowLocalLab,
      timeoutMs: Math.min(options.timeoutMs, 4000),
      followRedirects: false,
      method: 'GET',
    });
    const isXml =
      /xml/i.test(String(sitemap.headers['content-type'] ?? '')) ||
      /<urlset|<sitemapindex/i.test(sitemap.body.slice(0, 500));
    if (sitemap.statusCode === 200 && isXml) {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'sitemap.xml',
        outcome: 'info',
        summary: 'Publicly accessible (HTTP 200)',
      });
    } else {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'sitemap.xml',
        outcome: 'pass',
        summary: `HTTP ${sitemap.statusCode}`,
      });
    }
  } catch {
    checks.push({
      module: 'Common Misconfigurations',
      name: 'sitemap.xml',
      outcome: 'info',
      summary: 'Check skipped',
    });
  }

  await sleep(120);

  // 4. /.well-known/security.txt check (positive hygiene indicator)
  try {
    const secTxt = await safeFetchUrl(`${origin}/.well-known/security.txt`, {
      allowLocalLab: options.allowLocalLab,
      timeoutMs: Math.min(options.timeoutMs, 4000),
      followRedirects: false,
      method: 'GET',
    });
    if (secTxt.statusCode === 200 && /contact:/i.test(secTxt.body.slice(0, 1000))) {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'security.txt',
        outcome: 'pass',
        summary: 'Published at /.well-known/security.txt',
      });
    } else {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'security.txt',
        outcome: 'info',
        summary: 'Not published (optional best practice)',
      });
    }
  } catch {
    checks.push({
      module: 'Common Misconfigurations',
      name: 'security.txt',
      outcome: 'info',
      summary: 'Check skipped',
    });
  }

  await sleep(120);

  // 5. Non-invasive exposure indicator check for /.env (NEVER stores file content!)
  try {
    const envCheck = await safeFetchUrl(`${origin}/.env`, {
      allowLocalLab: options.allowLocalLab,
      timeoutMs: Math.min(options.timeoutMs, 4000),
      followRedirects: false,
      method: 'GET',
    });
    const contentType = String(envCheck.headers['content-type'] ?? '').toLowerCase();
    const notHtml = !contentType.includes('text/html');
    const looksLikeEnv =
      envCheck.statusCode === 200 &&
      notHtml &&
      /^[A-Z][A-Z0-9_]{2,}\s*=/m.test(envCheck.body.slice(0, 512));

    if (looksLikeEnv) {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'Environment File Indicator (/.env)',
        outcome: 'fail',
        summary: 'HTTP 200 — Environment key-value signature detected',
      });
      findings.push({
        checkKey: 'misconfig:env-exposed',
        module: 'Common Misconfigurations',
        title: 'Potential Environment Configuration File Exposed (/.env)',
        severity: 'Critical',
        status: 'issue',
        description:
          'A GET request to /.env returned HTTP 200 with a non-HTML content type matching environment variable assignment syntax. SafeLab did NOT download or store the file contents.',
        evidence: `GET /.env returned HTTP ${envCheck.statusCode} (Content-Type: ${contentType || 'unknown'}, key=value indicator matched; content discarded for safety).`,
        potentialImpact:
          'Exposed .env files commonly contain database credentials, signing keys, and third-party API secrets that can lead to full application compromise.',
        recommendedRemediation:
          'Immediately block web server access to dotfiles (such as /.env and /.git), move secrets out of the public web root, and rotate any credentials that may have been exposed.',
        technicalExplanation:
          'Misconfigured static roots or overly broad rewrite rules sometimes serve hidden configuration files directly over HTTP.',
        whyItMatters:
          'This is one of the highest-impact deployment mistakes new developers make. Secrets belong outside the public static directory and must be denied by the web server.',
        secureConfigExample: `# Nginx: deny access to hidden dotfiles\nlocation ~ /\\. {\n    deny all;\n    return 404;\n}`,
        secureConfigLang: 'nginx',
      });
    } else {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'Environment File Indicator (/.env)',
        outcome: 'pass',
        summary: `Protected (HTTP ${envCheck.statusCode})`,
      });
    }
  } catch {
    checks.push({
      module: 'Common Misconfigurations',
      name: 'Environment File Indicator (/.env)',
      outcome: 'info',
      summary: 'Check skipped',
    });
  }

  await sleep(120);

  // 6. Non-invasive exposure indicator check for /.git/HEAD (NEVER reads repo contents!)
  try {
    const gitCheck = await safeFetchUrl(`${origin}/.git/HEAD`, {
      allowLocalLab: options.allowLocalLab,
      timeoutMs: Math.min(options.timeoutMs, 4000),
      followRedirects: false,
      method: 'GET',
    });
    const looksLikeGitHead =
      gitCheck.statusCode === 200 &&
      /^ref:\s*refs\/[a-zA-Z0-9._/-]+/m.test(gitCheck.body.slice(0, 128));

    if (looksLikeGitHead) {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'Git Metadata Indicator (/.git/HEAD)',
        outcome: 'fail',
        summary: 'HTTP 200 — Git HEAD reference signature detected',
      });
      findings.push({
        checkKey: 'misconfig:git-exposed',
        module: 'Common Misconfigurations',
        title: 'Potential Git Repository Metadata Exposed (/.git/HEAD)',
        severity: 'Critical',
        status: 'issue',
        description:
          'A request to /.git/HEAD returned HTTP 200 containing a Git reference header. SafeLab did not download repository files or commit history.',
        evidence: `GET /.git/HEAD returned HTTP ${gitCheck.statusCode} (ref signature matched; content discarded).`,
        potentialImpact:
          'If the .git directory is web-accessible, attackers can reconstruct application source code, internal logic, and historical secrets.',
        recommendedRemediation:
          'Configure your web server to deny all requests matching /\\.git and deploy only build artifacts rather than raw Git working trees.',
        technicalExplanation:
          'Git stores commit history and metadata inside a hidden .git folder. When deployed inside a public document root without access rules, it becomes downloadable over HTTP.',
        whyItMatters:
          'Never serve the hidden .git directory publicly. Always block dotfiles at the web server level.',
        secureConfigExample: `# Nginx\nlocation ~ /\\.git {\n    deny all;\n    return 404;\n}`,
        secureConfigLang: 'nginx',
      });
    } else {
      checks.push({
        module: 'Common Misconfigurations',
        name: 'Git Metadata Indicator (/.git/HEAD)',
        outcome: 'pass',
        summary: `Protected (HTTP ${gitCheck.statusCode})`,
      });
    }
  } catch {
    checks.push({
      module: 'Common Misconfigurations',
      name: 'Git Metadata Indicator (/.git/HEAD)',
      outcome: 'info',
      summary: 'Check skipped',
    });
  }

  return { findings, checks };
}
