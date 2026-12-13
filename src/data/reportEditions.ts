export interface ReportEdition {
  slug: string;
  date: string;
  status: 'published' | 'scheduled';
  editionLabel: { zh: string; en: string };
  title: { zh: string; en: string };
  milestoneNote: { zh: string; en: string };
  pcafeHtmlPath?: string;
  pcafePdfPath?: string;
}

export const REPORT_EDITIONS: readonly ReportEdition[] = [
  {
    slug: '2026-12-14',
    date: '2026-12-14',
    status: 'published',
    editionLabel: {
      zh: '2026年12月14日测试版本（第 1 期）',
      en: '2026-12-14 Test Edition (Issue #1)',
    },
    title: {
      zh: '2026 全球 Top 1,000 与中国精选 500 网站后量子 TLS（PQC）态势实测报告',
      en: '2026 Global Top 1,000 & China Curated 500 Post-Quantum TLS (PQC) Report',
    },
    milestoneNote: {
      zh: '基线首期：首次同步公布全球 1,000（北美节点）与国内直连 500（含国密 TLCP 1.1）全量实测。',
      en: 'Baseline edition: first combined release of Global 1,000 (US-East) and China Curated 500 (China Mainland direct + TLCP 1.1).',
    },
    pcafeHtmlPath: '/reports/pqc-report-2026-12-14.html',
    pcafePdfPath: '/reports/pqc-report-2026-12-14.pdf',
  },
  {
    slug: '2026-12-31',
    date: '2026-12-31',
    status: 'scheduled',
    editionLabel: { zh: '2026年12月31日跟踪版（第 2 期）', en: '2026-12-31 Tracking Edition (Issue #2)' },
    title: {
      zh: '2026 年末收官复测：全球与国内 PQC / Chrome 2027 变化追踪',
      en: 'Year-End 2026 Rescan: Global & China PQC / Chrome 2027 Delta',
    },
    milestoneNote: {
      zh: '年末节点复测，对比 12/14 基线增量变化。',
      en: 'Year-end rescan measuring delta against the 2026-12-14 baseline.',
    },
  },
  {
    slug: '2027-01-15',
    date: '2027-01-15',
    status: 'scheduled',
    editionLabel: { zh: '2027年01月15日跟踪版（第 3 期）', en: '2027-01-15 Tracking Edition (Issue #3)' },
    title: {
      zh: '2027 开年半月报：短周期证书 100 天倒计时前瞻',
      en: 'Mid-January 2027 Rescan: SC-081v3 100-Day Countdown',
    },
    milestoneNote: {
      zh: '距离 2027-03-15 100 天证书上限生效前 2 个月。',
      en: 'Two months prior to the 2027-03-15 100-day certificate ceiling.',
    },
  },
  {
    slug: '2027-01-31',
    date: '2027-01-31',
    status: 'scheduled',
    editionLabel: { zh: '2027年01月31日跟踪版（第 4 期）', en: '2027-01-31 Tracking Edition (Issue #4)' },
    title: {
      zh: '2027 年 1 月末复测：云厂商与国内主流站点 ML-KEM 推进观察',
      en: 'Late-January 2027 Rescan: Cloud & China ML-KEM Adoption Check',
    },
    milestoneNote: {
      zh: '跟踪 2027 Q1 各大 CDN 与国内云边缘节点 PQC 放量进度。',
      en: 'Tracks Q1 2027 ML-KEM rollout across global CDNs and domestic cloud edges.',
    },
  },
  {
    slug: '2027-02-15',
    date: '2027-02-15',
    status: 'scheduled',
    editionLabel: { zh: '2027年02月15日跟踪版（第 5 期）', en: '2027-02-15 Tracking Edition (Issue #5)' },
    title: {
      zh: '2027-03-15 生效前 28 天预警复测',
      en: 'T-28 Days Rescan Before 2027-03-15 Enforcement',
    },
    milestoneNote: {
      zh: 'SC-081v3 100 天证书上限生效前 28 天，核查超期证书与自动化续签收敛情况。',
      en: '28 days before SC-081v3 100-day ceiling; checks legacy cert convergence.',
    },
  },
  {
    slug: '2027-03-01',
    date: '2027-03-01',
    status: 'scheduled',
    editionLabel: { zh: '2027年03月01日跟踪版（第 6 期）', en: '2027-03-01 Tracking Edition (Issue #6)' },
    title: {
      zh: '2027-03-15 生效前两周冲刺复测',
      en: 'T-14 Days Pre-Deadline Sprint Rescan',
    },
    milestoneNote: {
      zh: '生效前两周最终排查：Chrome 2027 风险根证书与 100 天短周期证书最后窗口。',
      en: 'Final two-week pre-deadline check for Chrome 2027 CA risk and 100-day certs.',
    },
  },
  {
    slug: '2027-03-15',
    date: '2027-03-15',
    status: 'scheduled',
    editionLabel: { zh: '2027年03月15日里程碑版（第 7 期）', en: '2027-03-15 Milestone Edition (Issue #7)' },
    title: {
      zh: '2027 年 3 月 15 日里程碑全量复测与季度演进总报告',
      en: 'March 15, 2027 Milestone Rescan & Quarterly Trend Report',
    },
    milestoneNote: {
      zh: '100 天证书上限正式生效日全量实测，输出 2026-12-14 至 2027-03-15 连续 7 期趋势曲线。',
      en: 'Full enforcement-day rescan producing the 7-issue trend curve from 2026-12-14 to 2027-03-15.',
    },
  },
] as const;
