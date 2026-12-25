import type { FindingInput } from '../types.ts';
import { safeFetchUrl, sleep } from '../safety.ts';
import type { ModuleScanResult } from './headerScanner.ts';

// Strictly small, explicitly defined set of safe paths (no crawling!)
const SAFE_DIRECTORY_PATHS = [
  '/uploads/',
  '/images/',
  '/assets/',
  '/static/',
  '/files/',
  '/backup/',
];

const DIRECTORY_INDEX_PATTERNS: RegExp[] = [
  /<title>\s*index of\s+\//i,
  /<h1>\s*index of\s+\//i,
  /parent directory<\/a>/i,
  /directory listing for\s+\//i,
  /\[to parent directory\]/i,
];

export async function runDirectoryScanner(
  baseUrl: string,
  options: { allowLocalLab: boolean; timeoutMs: number }
): Promise<ModuleScanResult> {
  const findings: FindingInput[] = [];
  const checks: ModuleScanResult['checks'] = [];
  const origin = new URL(baseUrl).origin;
  const exposedPaths: string[] = [];

  for (const relPath of SAFE_DIRECTORY_PATHS) {
    const testUrl = `${origin}${relPath}`;
    try {
      const resp = await safeFetchUrl(testUrl, {
        allowLocalLab: options.allowLocalLab,
        timeoutMs: Math.min(options.timeoutMs, 4500),
        followRedirects: false,
        method: 'GET',
      });

      const looksLikeListing =
        resp.statusCode === 200 &&
        /text\/html/i.test(String(resp.headers['content-type'] ?? '')) &&
        DIRECTORY_INDEX_PATTERNS.some((pattern) => pattern.test(resp.body.slice(0, 8000)));

      if (looksLikeListing) {
        exposedPaths.push(relPath);
        checks.push({
          module: 'Directory Listing',
          name: relPath,
          outcome: 'fail',
          summary: `HTTP ${resp.statusCode} — Directory index signature detected`,
        });
      } else {
        checks.push({
          module: 'Directory Listing',
          name: relPath,
          outcome: 'pass',
          summary: `HTTP ${resp.statusCode} — No directory index exposed`,
        });
      }
    } catch {
      checks.push({
        module: 'Directory Listing',
        name: relPath,
        outcome: 'info',
        summary: 'Check skipped (unreachable or timed out)',
      });
    }

    // Polite sequential pacing between requests
    await sleep(120);
  }

  if (exposedPaths.length > 0) {
    findings.push({
      checkKey: 'dir:listing:exposed',
      module: 'Directory Listing',
      title: 'Public Directory Listing Enabled',
      severity: 'Medium',
      status: 'issue',
      description: `The server returned an auto-generated directory index page for ${exposedPaths.length} common path(s): ${exposedPaths.join(', ')}.`,
      evidence: `Directory index markers matched on: ${exposedPaths.join(', ')}`,
      potentialImpact:
        'Visitors can browse filenames inside server directories directly, potentially revealing draft documents, unlinked assets, backup archives, or internal naming patterns.',
      recommendedRemediation:
        'Disable automatic directory indexing on the web server (autoindex off in Nginx, Options -Indexes in Apache) and serve explicit index pages or 403/404 responses.',
      technicalExplanation:
        'When no default index file (such as index.html) exists inside a folder, misconfigured web servers print a clickable HTML list of every file in that directory.',
      whyItMatters:
        'Even files you never linked publicly become easy to discover when the server lists the entire folder automatically.',
      secureConfigExample: `# Nginx\nautoindex off;\n\n# Apache\nOptions -Indexes`,
      secureConfigLang: 'nginx',
      referenceUrl: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information',
    });
  } else {
    findings.push({
      checkKey: 'dir:listing:pass',
      module: 'Directory Listing',
      title: 'No Open Directory Listings Detected',
      severity: 'Informational',
      status: 'pass',
      description: `None of the ${SAFE_DIRECTORY_PATHS.length} checked safe paths exposed an auto-generated directory index.`,
      evidence: `Checked paths: ${SAFE_DIRECTORY_PATHS.join(', ')}`,
      potentialImpact: 'No directory index exposure observed within the controlled check list.',
      recommendedRemediation: 'Keep auto-indexing disabled globally across all virtual hosts and deployment environments.',
      technicalExplanation: 'Disabling directory browsing ensures unlinked files inside asset or upload folders cannot be enumerated casually.',
      whyItMatters: 'SafeLab checks only a tiny fixed set of folders rather than crawling the site, confirming basic hardening without creating unnecessary load.',
      secureConfigExample: `autoindex off;`,
      secureConfigLang: 'nginx',
    });
  }

  return { findings, checks };
}
