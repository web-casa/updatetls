export type Lang = 'en' | 'zh';

export const SUPPORTED_LANGS: readonly Lang[] = ['en', 'zh'] as const;

export function parseLang(raw: string | undefined): Lang | null {
  if (raw === 'en' || raw === 'zh') return raw;
  return null;
}

export function normalizeSiteBase(site: URL | undefined, fallbackOrigin: string): string {
  const raw = site ? site.toString() : fallbackOrigin;
  return raw.replace(/\/+$/, '');
}

export function buildCanonicalPath(lang: Lang, subPath: string): string {
  const clean = subPath.replace(/^\/+/, '').replace(/\/+$/, '');
  return clean ? `/${lang}/${clean}/` : `/${lang}/`;
}

export function buildHreflangLinks(base: string, subPath: string) {
  const enUrl = `${base}${buildCanonicalPath('en', subPath)}`;
  const zhUrl = `${base}${buildCanonicalPath('zh', subPath)}`;
  return {
    en: enUrl,
    zh: zhUrl,
    xDefault: enUrl,
  };
}

export const UI_COPY = {
  en: {
    htmlLang: 'en',
    brandTag: 'Free · Open-Source · No Login',
    nav: {
      diagnostics: 'Live Probe',
      matrix: 'PQC Matrix',
      generator: 'Config Diff',
      audit: 'Offline CLI',
      roadmap: '2027 Roadmap',
      cta: 'Run Offline CLI',
      switchLabel: '中文',
    },
    alert: {
      prefix: 'CHROME POLICY (MAR 15, 2027):',
      body: 'Planned distrust of ECDSA P-256 CA keys · Let’s Encrypt targets early Feb 2027 for MTC',
      link: 'Timeline →',
    },
    footer: {
      desc: '100% free, open-source Post-Quantum TLS observation workbench powered by a unified Go 1.27 engine.',
      privacy:
        'Privacy boundary: The offline Go CLI writes 0600 files locally and sends zero telemetry. Public web scans transmit the target hostname to our server and Cloudflare Turnstile/WAF for abuse prevention.',
      endpoints: 'Public Endpoints',
      modules: 'Modules',
    },
  },
  zh: {
    htmlLang: 'zh-Hans',
    brandTag: '免费开源 · 免登录',
    nav: {
      diagnostics: '在线观测',
      matrix: '兼容矩阵',
      generator: '配置参考',
      audit: '离线探针',
      roadmap: '2027 时间轴',
      cta: '获取离线探针',
      switchLabel: 'EN',
    },
    alert: {
      prefix: 'CHROME 计划政策（2027-03-15）：',
      body: '计划停信 ECDSA P-256 CA 密钥 · Let’s Encrypt 以 2027 年 2 月初为 MTC 目标（尚未公布确定日期）',
      link: '查看时间轴 →',
    },
    footer: {
      desc: '100% 免费开源的后量子 TLS 观测与升级辅助工作台，由统一 Go 1.27 探测引擎驱动。',
      privacy:
        '隐私边界：离线 Go 探针仅在本地写入 0600 报告文件，零遥测零上传；公网在线扫描会将你输入的域名发往本服务端与 Cloudflare Turnstile/WAF 用于防刷校验。',
      endpoints: '公开接口',
      modules: '功能模块',
    },
  },
} as const;
