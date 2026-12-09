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
      groups: {
        check: 'Check',
        knowledge: 'Knowledge',
        upgrade: 'Upgrade',
        audit: 'Audit',
        developers: 'Developers',
      },
      diagnostics: 'Live TLS & QUIC',
      chrome2027: 'Chrome 2027 Checker',
      matrix: 'PQC Matrix',
      generator: 'Config Generator',
      audit: 'Offline Host CLI',
      project: 'Dependency Quick Check',
      browser: 'Browser PQC Check',
      gm: 'GM/TLCP Hub',
      fleet: 'Multi-Host Fleet',
      roadmap: 'Standards Tracker',
      cta: 'Offline CLI',
      switchLabel: '中文',
    },
    alert: {
      prefix: 'CHROME POLICY (MAR 15, 2027):',
      body: 'Chrome 164+ plans to distrust ECDSA P-256 CA keys (~25% of unexpired chains) · Verify against Chrome Root Store v45',
      link: 'Check Your Chain →',
    },
    footer: {
      desc: 'UpdateTLS — The Open-Source Cryptographic Readiness Platform. Detect, assess, upgrade, and verify your infrastructure for the post-quantum era with a unified Go 1.27 engine.',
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
      groups: {
        check: '检测 Check',
        knowledge: '知识库',
        upgrade: '升级配置',
        audit: '离线审计',
        developers: '开发者',
      },
      diagnostics: '在线 TLS & QUIC',
      chrome2027: 'Chrome 2027 证书检测',
      matrix: 'PQC 兼容矩阵',
      generator: '配置生成器',
      audit: '离线主机探针',
      project: '依赖快速检查',
      browser: '浏览器 PQC 检测',
      gm: '国密 TLCP 专题',
      fleet: '多主机 Fleet 汇总',
      roadmap: '标准跟踪中心',
      cta: '离线探针',
      switchLabel: 'EN',
    },
    alert: {
      prefix: 'CHROME 计划政策（2027-03-15）：',
      body: 'Chrome 164+ 计划停信 ECDSA P-256 CA 密钥（影响约 25% 未过期链）· 基于内置 Chrome Root Store v45 实测信任路径',
      link: '立即检测证书链 →',
    },
    footer: {
      desc: 'UpdateTLS — 开源密码学安全检测与后量子迁移平台。基于统一 Go 1.27 静态引擎，覆盖在线检测、Chrome 2027 信任路径、兼容知识库、配置生成与离线主机审计。',
      privacy:
        '隐私边界：离线 Go 探针仅在本地写入 0600 报告文件，零遥测零上传；公网在线扫描会将你输入的域名发往本服务端与 Cloudflare Turnstile/WAF 用于防刷校验。',
      endpoints: '公开接口',
      modules: '功能模块',
    },
  },
} as const;
