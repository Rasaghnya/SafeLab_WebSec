import PDFDocument from 'pdfkit';
import { SCAN_TYPE_LABELS, type FindingRecord, type ScanRecord, type Severity } from '../types.ts';

const SEVERITY_COLORS: Record<Severity, string> = {
  Critical: '#DC2626',
  High: '#EA580C',
  Medium: '#CA8A04',
  Low: '#0284C7',
  Informational: '#64748B',
};

export function generateScanPdfBuffer(
  scan: ScanRecord,
  findings: FindingRecord[]
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      margin: 48,
      size: 'A4',
      info: {
        Title: `SafeLab Security Assessment - ${scan.id}`,
        Author: 'SafeLab Web Application Security Scanner',
        Subject: `Security assessment report for ${scan.targetUrl}`,
      },
    });

    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const pageWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
    const issueFindings = findings.filter((f) => f.status === 'issue');
    const passFindings = findings.filter((f) => f.status === 'pass');

    // Header Banner
    doc.rect(0, 0, doc.page.width, 96).fill('#0B1120');
    doc
      .fillColor('#38BDF8')
      .font('Helvetica-Bold')
      .fontSize(11)
      .text('SAFELAB SECURITY ASSESSMENT REPORT', 48, 28, { characterSpacing: 1 });
    doc
      .fillColor('#F8FAFC')
      .font('Helvetica-Bold')
      .fontSize(20)
      .text(scan.targetUrl, 48, 46, { width: pageWidth - 110, lineBreak: false, ellipsis: true });
    doc
      .fillColor('#94A3B8')
      .font('Helvetica')
      .fontSize(9)
      .text(`Scan ID: ${scan.id}  |  Generated: ${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC`, 48, 72);

    // Score Callout in top right
    const scoreText = scan.securityScore !== null ? `${scan.securityScore}/100` : 'N/A';
    doc
      .fillColor('#38BDF8')
      .font('Helvetica-Bold')
      .fontSize(22)
      .text(scoreText, doc.page.width - 148, 34, { width: 100, align: 'right' });
    doc
      .fillColor('#CBD5E1')
      .font('Helvetica')
      .fontSize(8)
      .text(scan.assessmentBand ?? scan.status.toUpperCase(), doc.page.width - 168, 60, { width: 120, align: 'right' });

    doc.y = 118;

    // Executive Summary
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(13).text('1. Executive Summary');
    doc.moveTo(48, doc.y + 3).lineTo(48 + pageWidth, doc.y + 3).strokeColor('#CBD5E1').lineWidth(0.75).stroke();
    doc.moveDown(0.6);

    doc
      .fillColor('#334155')
      .font('Helvetica')
      .fontSize(10)
      .text(
        scan.assessmentSummary ??
          'This report summarizes non-invasive configuration and defensive security checks executed by SafeLab.',
        { width: pageWidth, lineGap: 3 }
      );
    doc.moveDown(0.8);

    // Target & Scan Configuration Table
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(13).text('2. Target & Scan Configuration');
    doc.moveTo(48, doc.y + 3).lineTo(48 + pageWidth, doc.y + 3).strokeColor('#CBD5E1').lineWidth(0.75).stroke();
    doc.moveDown(0.6);

    const metaRows: [string, string][] = [
      ['Target URL', scan.targetUrl],
      ['Final URL', scan.finalUrl ?? scan.normalizedUrl],
      ['Scan Profile', SCAN_TYPE_LABELS[scan.scanType] ?? scan.scanType],
      ['Scan Status', scan.status.toUpperCase()],
      ['HTTP Response Status', scan.httpStatusCode !== null ? String(scan.httpStatusCode) : 'N/A'],
      ['Scan Duration', scan.durationMs !== null ? `${(scan.durationMs / 1000).toFixed(2)}s` : 'N/A'],
      ['Redirects Followed', `${scan.redirectCount} (${scan.followRedirects ? 'enabled' : 'disabled'})`],
      ['Local Lab Mode', scan.allowLocalLab ? 'Enabled' : 'Disabled (public targets only)'],
      ['Authorization Confirmed', scan.authorized ? 'Yes (explicitly confirmed)' : 'No'],
      ['Server Banner', scan.serverBanner ?? 'Not disclosed'],
      ['Completed Timestamp', scan.completedAt ? scan.completedAt.replace('T', ' ').slice(0, 19) + ' UTC' : 'Pending'],
    ];

    for (const [label, value] of metaRows) {
      const rowY = doc.y;
      doc.fillColor('#475569').font('Helvetica-Bold').fontSize(9).text(label, 48, rowY, { width: 165 });
      doc.fillColor('#0F172A').font('Helvetica').fontSize(9).text(value, 220, rowY, { width: pageWidth - 172 });
      doc.moveDown(0.35);
    }

    doc.moveDown(0.8);

    // Findings Severity Summary
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(13).text('3. Findings Severity Summary');
    doc.moveTo(48, doc.y + 3).lineTo(48 + pageWidth, doc.y + 3).strokeColor('#CBD5E1').lineWidth(0.75).stroke();
    doc.moveDown(0.6);

    const boxWidth = (pageWidth - 40) / 5;
    const summaryBoxes: { label: string; count: number; color: string }[] = [
      { label: 'Critical', count: scan.criticalCount, color: SEVERITY_COLORS.Critical },
      { label: 'High', count: scan.highCount, color: SEVERITY_COLORS.High },
      { label: 'Medium', count: scan.mediumCount, color: SEVERITY_COLORS.Medium },
      { label: 'Low', count: scan.lowCount, color: SEVERITY_COLORS.Low },
      { label: 'Info', count: scan.infoCount, color: SEVERITY_COLORS.Informational },
    ];

    const boxTop = doc.y;
    summaryBoxes.forEach((b, idx) => {
      const x = 48 + idx * (boxWidth + 10);
      doc.rect(x, boxTop, boxWidth, 48).fillAndStroke('#F8FAFC', '#E2E8F0');
      doc.rect(x, boxTop, boxWidth, 4).fill(b.color);
      doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(16).text(String(b.count), x, boxTop + 12, {
        width: boxWidth,
        align: 'center',
      });
      doc.fillColor('#64748B').font('Helvetica').fontSize(8).text(b.label.toUpperCase(), x, boxTop + 32, {
        width: boxWidth,
        align: 'center',
      });
    });
    doc.y = boxTop + 62;

    doc
      .fillColor('#475569')
      .font('Helvetica')
      .fontSize(8.5)
      .text(
        'Scoring Methodology: Score starts at 100. Deductions per unique finding: Critical (-25), High (-15), Medium (-8), Low (-4), Informational (0). Missing security headers are never classified as Critical.',
        { width: pageWidth, lineGap: 2 }
      );
    doc.moveDown(1);

    // Detailed Findings
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(13).text('4. Detailed Findings & Remediation');
    doc.moveTo(48, doc.y + 3).lineTo(48 + pageWidth, doc.y + 3).strokeColor('#CBD5E1').lineWidth(0.75).stroke();
    doc.moveDown(0.7);

    if (issueFindings.length === 0) {
      doc
        .fillColor('#059669')
        .font('Helvetica-Bold')
        .fontSize(10)
        .text('No security issues or misconfigurations were identified across the executed modules.');
      doc.moveDown(0.5);
    } else {
      issueFindings.forEach((finding, index) => {
        if (doc.y > doc.page.height - 210) {
          doc.addPage();
        }
        const color = SEVERITY_COLORS[finding.severity];
        doc
          .fillColor(color)
          .font('Helvetica-Bold')
          .fontSize(8.5)
          .text(`[${finding.severity.toUpperCase()}]  ${finding.module}  (Score impact: -${finding.scoreDeduction})`);
        doc
          .fillColor('#0F172A')
          .font('Helvetica-Bold')
          .fontSize(11)
          .text(`${index + 1}. ${finding.title}`);
        doc.moveDown(0.25);

        const sections: [string, string][] = [
          ['Description', finding.description],
          ['Observed Evidence', finding.evidence],
          ['Potential Impact', finding.potentialImpact],
          ['Recommended Remediation', finding.recommendedRemediation],
        ];
        for (const [heading, content] of sections) {
          doc.fillColor('#334155').font('Helvetica-Bold').fontSize(8.5).text(`${heading}: `, { continued: true });
          doc.fillColor('#475569').font('Helvetica').fontSize(8.5).text(content, { lineGap: 1.5 });
          doc.moveDown(0.15);
        }

        if (finding.secureConfigExample) {
          doc.moveDown(0.15);
          doc.fillColor('#334155').font('Helvetica-Bold').fontSize(8).text('Example Secure Configuration:');
          const codeY = doc.y + 2;
          const codeHeight = Math.min(80, finding.secureConfigExample.split('\n').length * 10 + 10);
          doc.rect(48, codeY, pageWidth, codeHeight).fill('#F1F5F9');
          doc
            .fillColor('#0F172A')
            .font('Courier')
            .fontSize(7.5)
            .text(finding.secureConfigExample, 56, codeY + 5, { width: pageWidth - 16, lineGap: 1.5 });
          doc.y = codeY + codeHeight + 4;
        }

        doc.moveTo(48, doc.y + 4).lineTo(48 + pageWidth, doc.y + 4).strokeColor('#E2E8F0').lineWidth(0.5).stroke();
        doc.moveDown(0.8);
      });
    }

    // Passing checks appendix
    if (passFindings.length > 0) {
      if (doc.y > doc.page.height - 140) doc.addPage();
      doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(12).text('5. Verified Baseline Checks');
      doc.moveTo(48, doc.y + 3).lineTo(48 + pageWidth, doc.y + 3).strokeColor('#CBD5E1').lineWidth(0.75).stroke();
      doc.moveDown(0.5);

      for (const pass of passFindings) {
        doc
          .fillColor('#059669')
          .font('Helvetica-Bold')
          .fontSize(9)
          .text(`PASS — ${pass.title} `, { continued: true });
        doc.fillColor('#64748B').font('Helvetica').fontSize(8.5).text(`(${pass.module})`);
        doc.moveDown(0.2);
      }
    }

    // Disclaimer footer
    doc.moveDown(1);
    doc
      .fillColor('#64748B')
      .font('Helvetica')
      .fontSize(8)
      .text(
        'SafeLab Disclaimer: This report reflects non-invasive defensive configuration checks performed solely with explicit authorization. It does not perform exploitation, credential attacks, or destructive testing.',
        { width: pageWidth, lineGap: 2 }
      );

    doc.end();
  });
}
