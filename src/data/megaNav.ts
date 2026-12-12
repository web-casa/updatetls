import { buildCanonicalPath, type Lang } from '../i18n/config';

export function megaIconPaths(icon: MegaNavItem['icon']): string {
  switch (icon) {
    case 'pulse':
      return '<path d="M2.5 10h3l2-5.5 3 11 2.2-5.5H17.5" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>';
    case 'shield':
      return '<path d="M10 2.5L3.8 5.2v4.6c0 4.2 2.6 6.9 6.2 8.2 3.6-1.3 6.2-4 6.2-8.2V5.2L10 2.5Z" stroke="currentColor" stroke-width="1.65" stroke-linejoin="round"/><path d="M7.5 10.2l1.8 1.8 3.4-3.6" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>';
    case 'globe':
      return '<circle cx="10" cy="10" r="7.2" stroke="currentColor" stroke-width="1.65"/><path d="M2.8 10h14.4M10 2.8c2 2.1 3 4.5 3 7.2s-1 5.1-3 7.2c-2-2.1-3-4.5-3-7.2s1-5.1 3-7.2Z" stroke="currentColor" stroke-width="1.5"/>';
    case 'book':
      return '<path d="M4 3.5h9.5A2.5 2.5 0 0 1 16 6v10.5H6.5A2.5 2.5 0 0 1 4 14V3.5Z" stroke="currentColor" stroke-width="1.65"/><path d="M4 13.5h12M7.5 7.2h5" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"/>';
    case 'grid':
      return '<rect x="3.2" y="3.2" width="5.6" height="5.6" rx="1.4" stroke="currentColor" stroke-width="1.65"/><rect x="11.2" y="3.2" width="5.6" height="5.6" rx="1.4" stroke="currentColor" stroke-width="1.65"/><rect x="3.2" y="11.2" width="5.6" height="5.6" rx="1.4" stroke="currentColor" stroke-width="1.65"/><rect x="11.2" y="11.2" width="5.6" height="5.6" rx="1.4" stroke="currentColor" stroke-width="1.65"/>';
    case 'clock':
      return '<circle cx="10" cy="10" r="7.2" stroke="currentColor" stroke-width="1.65"/><path d="M10 6v4.2l2.8 1.8" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>';
    case 'seal':
      return '<path d="M10 2.6l2.2 1.5 2.6-.3.9 2.5 2.1 1.6-.9 2.5.9 2.5-2.1 1.6-.9 2.5-2.6-.3-2.2 1.5-2.2-1.5-2.6.3-.9-2.5-2.1-1.6.9-2.5-.9-2.5 2.1-1.6.9-2.5 2.6.3L10 2.6Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><circle cx="10" cy="10.4" r="2.6" stroke="currentColor" stroke-width="1.6"/>';
    case 'sliders':
      return '<path d="M4 6h12M4 10h12M4 14h12" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"/><circle cx="7.5" cy="6" r="1.8" fill="currentColor"/><circle cx="12.8" cy="10" r="1.8" fill="currentColor"/><circle cx="8.5" cy="14" r="1.8" fill="currentColor"/>';
    case 'bolt':
      return '<path d="M11.2 2.6L4.8 10.8h4.7l-.7 6.6 6.4-8.2h-4.7l.7-6.6Z" stroke="currentColor" stroke-width="1.65" stroke-linejoin="round"/>';
    case 'db':
      return '<ellipse cx="10" cy="5.2" rx="6.2" ry="2.4" stroke="currentColor" stroke-width="1.65"/><path d="M3.8 5.2v9.6c0 1.3 2.8 2.4 6.2 2.4s6.2-1.1 6.2-2.4V5.2M3.8 10c0 1.3 2.8 2.4 6.2 2.4s6.2-1.1 6.2-2.4" stroke="currentColor" stroke-width="1.65"/>';
    case 'terminal':
      return '<rect x="2.8" y="3.8" width="14.4" height="12.4" rx="2.4" stroke="currentColor" stroke-width="1.65"/><path d="M6.2 8l2.5 2.2-2.5 2.2M10.5 12.5h3.2" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>';
    case 'lock':
      return '<rect x="4.5" y="9.2" width="11" height="7.6" rx="2.2" stroke="currentColor" stroke-width="1.65"/><path d="M6.8 9.2V6.8a3.2 3.2 0 0 1 6.4 0v2.4" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"/>';
    case 'cpu':
      return '<rect x="5.2" y="5.2" width="9.6" height="9.6" rx="2" stroke="currentColor" stroke-width="1.65"/><rect x="8" y="8" width="4" height="4" rx="0.8" stroke="currentColor" stroke-width="1.5"/><path d="M8 2.8v2.4M12 2.8v2.4M8 14.8v2.4M12 14.8v2.4M2.8 8h2.4M2.8 12h2.4M14.8 8h2.4M14.8 12h2.4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>';
    case 'box':
      return '<path d="M10 2.8l6.5 3.6v7.2L10 17.2l-6.5-3.6V6.4L10 2.8Z" stroke="currentColor" stroke-width="1.65" stroke-linejoin="round"/><path d="M3.5 6.4L10 10l6.5-3.6M10 10v7.2" stroke="currentColor" stroke-width="1.5"/>';
    case 'layers':
      return '<path d="M10 3.2l6.8 3.6L10 10.4 3.2 6.8 10 3.2Z" stroke="currentColor" stroke-width="1.65" stroke-linejoin="round"/><path d="M3.2 10.2L10 13.8l6.8-3.6M3.2 13.4L10 17l6.8-3.6" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>';
    case 'code':
      return '<path d="M6.8 6.5L3.2 10l3.6 3.5M13.2 6.5L16.8 10l-3.6 3.5M11.2 4.5l-2.4 11" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>';
    case 'api':
      return '<circle cx="5.2" cy="10" r="2.2" stroke="currentColor" stroke-width="1.65"/><circle cx="14.8" cy="5.5" r="2.2" stroke="currentColor" stroke-width="1.65"/><circle cx="14.8" cy="14.5" r="2.2" stroke="currentColor" stroke-width="1.65"/><path d="M7.2 9l5.6-2.6M7.2 11l5.6 2.6" stroke="currentColor" stroke-width="1.5"/>';
    case 'rss':
      return '<path d="M4.2 11.2a4.6 4.6 0 0 1 4.6 4.6M4.2 6.2a9.6 9.6 0 0 1 9.6 9.6" stroke="currentColor" stroke-width="1.75" stroke-linecap="round"/><circle cx="5.2" cy="14.8" r="1.4" fill="currentColor"/>';
    case 'git':
      return '<circle cx="6" cy="5.5" r="2" stroke="currentColor" stroke-width="1.65"/><circle cx="6" cy="14.5" r="2" stroke="currentColor" stroke-width="1.65"/><circle cx="14.2" cy="8.5" r="2" stroke="currentColor" stroke-width="1.65"/><path d="M6 7.5v5M14.2 10.5c0 2.2-1.8 3-4.2 3H8" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"/>';
  }
}

export interface MegaNavItem {
  id: string;
  href: string;
  title: string;
  desc: string;
  badge?: string;
  external?: boolean;
  icon: 'pulse' | 'shield' | 'globe' | 'book' | 'grid' | 'clock' | 'seal' | 'sliders' | 'bolt' | 'db' | 'terminal' | 'lock' | 'cpu' | 'box' | 'layers' | 'code' | 'api' | 'rss' | 'git';
}

export interface MegaNavSpotlight {
  eyebrow: string;
  title: string;
  desc: string;
  ctaLabel: string;
  ctaHref: string;
  tone: 'lime' | 'dark' | 'soft';
  pills?: Array<{ label: string; href: string }>;
}

export interface MegaNavGroup {
  id: 'check' | 'knowledge' | 'upgrade' | 'audit' | 'developers';
  label: string;
  summary: string;
  items: MegaNavItem[];
  spotlight: MegaNavSpotlight;
}

export function getMegaNavGroups(lang: Lang): MegaNavGroup[] {
  const isZh = lang === 'zh';

  if (isZh) {
    return [
      {
        id: 'check',
        label: '在线检测',
        summary: '公网协议实时握手与浏览器兼容性核验',
        items: [
          {
            id: 'diagnostics',
            href: buildCanonicalPath(lang, ''),
            title: '在线 TLS 与 QUIC 检测',
            desc: '实测混合 ML-KEM、纯 MLKEM1024 与 8 项公网加密协议握手',
            badge: '核心',
            icon: 'pulse',
          },
          {
            id: 'chrome2027',
            href: buildCanonicalPath(lang, 'chrome-2027'),
            title: 'Chrome 2027 证书检测',
            desc: '核验 Chrome 根证书库信任路径，排查 P-256 中间 CA 停信风险',
            badge: '紧迫',
            icon: 'shield',
          },
          {
            id: 'cert-lifecycle',
            href: buildCanonicalPath(lang, 'certificate-readiness'),
            title: '证书生命周期就绪度',
            desc: '对照 SC-081v3 核验 200 天 / 100 天 / 47 天有效期与自动化改造',
            badge: '新',
            icon: 'clock',
          },
          {
            id: 'browser',
            href: buildCanonicalPath(lang, 'browser'),
            title: '浏览器后量子检测',
            desc: '检测你当前使用的客户端浏览器是否已启用后量子密钥交换',
            icon: 'globe',
          },
          {
            id: 'march2027',
            href: buildCanonicalPath(lang, 'march-2027'),
            title: '我的网站 2027 年 3 月还打得开吗？',
            desc: '3 秒白话自查你的网站是否会触发 Chrome 整页红色证书拦截',
            badge: '站长必查',
            icon: 'clock',
          },
          {
            id: 'aiEra',
            href: buildCanonicalPath(lang, 'ai-era-security'),
            title: '我的网站通信在 AI 时代还安全吗？',
            desc: '一键体检网站与 API 是否具备防抓包囤积、抗回溯解密能力',
            badge: '热门体检',
            icon: 'lock',
          },
        ],
        spotlight: {
          eyebrow: '2027-03-15 政策节点',
          title: '排查 ECDSA P-256 中间 CA 停信隐患',
          desc: '服务器发送的证书链不等于浏览器最终构建的信任路径，一键核验全部交叉签名链。',
          ctaLabel: '立即排查证书链 →',
          ctaHref: buildCanonicalPath(lang, 'chrome-2027'),
          tone: 'dark',
        },
      },
      {
        id: 'knowledge',
        label: '知识库',
        summary: '结构化兼容数据、深度文档与标准时间轴',
        items: [
          {
            id: 'docs',
            href: buildCanonicalPath(lang, 'docs'),
            title: '后量子知识库文档',
            desc: '65+ 篇双语深度指南，涵盖系统回移补丁、编译条件与验证命令',
            badge: '推荐',
            icon: 'book',
          },
          {
            id: 'legacy-compile-guide',
            href: '/zh/docs/guides/legacy-os-custom-openssl/',
            title: '旧系统隔离源与多密码栈实战',
            desc: 'EL8 / Debian 12 / Ubuntu 24.04 隔离 RPM/DEB 源与 OpenSSL 3.5 / AWS-LC / BoringSSL 编译',
            badge: '实战',
            icon: 'sliders',
          },
          {
            id: 'matrix',
            href: buildCanonicalPath(lang, 'matrix'),
            title: '后量子兼容矩阵',
            desc: '64 款发行版、密码库、Web 服务器与数据库支持状态全景对比',
            icon: 'grid',
          },
          {
            id: 'observatory',
            href: buildCanonicalPath(lang, 'observatory'),
            title: '全球 TLS 观测站',
            desc: 'Tranco Top 1,000 真实握手实测与开放研究数据集',
            badge: '新',
            icon: 'pulse',
          },
          {
            id: 'vendors',
            href: buildCanonicalPath(lang, 'vendors'),
            title: '全球云厂商追踪',
            desc: '10 家主流云与 CDN 厂商官方 PQC 路线图与实测对比',
            badge: '新',
            icon: 'globe',
          },
          {
            id: 'roadmap',
            href: buildCanonicalPath(lang, 'roadmap'),
            title: '标准跟踪中心',
            desc: '持续追踪 NIST FIPS 203/204、IR 8547 与各大浏览器迁移时间表',
            icon: 'clock',
          },
          {
            id: 'gm',
            href: buildCanonicalPath(lang, 'gm'),
            title: '国密与信创专题',
            desc: '覆盖 Tongsuo 双证书 TLCP、RFC 8998 与国产操作系统实测对照',
            icon: 'seal',
          },
        ],
        spotlight: {
          eyebrow: '热门专题直达',
          title: '按真实运行环境查阅升级依据',
          desc: '严格区分底层密码库能力、软件构建依赖与默认启用状态。',
          ctaLabel: '浏览知识库首页 →',
          ctaHref: buildCanonicalPath(lang, 'docs'),
          tone: 'soft',
          pills: [
            { label: '旧系统自编译 PQC', href: '/zh/docs/guides/legacy-os-custom-openssl/' },
            { label: 'OpenSSL 3.5', href: '/zh/docs/libraries/openssl-3-5/' },
            { label: 'Debian 13', href: '/zh/docs/distros/debian-13/' },
            { label: 'Nginx', href: '/zh/docs/webservers/nginx/' },
          ],
        },
      },
      {
        id: 'upgrade',
        label: '配置生成',
        summary: '附带环境预检、握手验证与一键回滚的生产配方',
        items: [
          {
            id: 'rec-nginx',
            href: `${buildCanonicalPath(lang, 'generator')}?os=debian-13&service=nginx&policy=pqc-preferred`,
            title: 'Nginx 后量子优先配方',
            desc: '基于 OpenSSL 3.5 开启 X25519MLKEM768 并保留传统客户端回退',
            badge: '实测通过',
            icon: 'sliders',
          },
          {
            id: 'rec-caddy',
            href: `${buildCanonicalPath(lang, 'generator')}?os=ubuntu-2404&service=caddy&policy=pqc-preferred`,
            title: 'Caddy 零编译升级配方',
            desc: '利用 Go 原生协议栈快速启用 HTTPS 与 HTTP/3 混合后量子握手',
            icon: 'bolt',
          },
          {
            id: 'rec-pg',
            href: `${buildCanonicalPath(lang, 'generator')}?os=debian-13&service=postgresql&policy=pqc-preferred`,
            title: 'PostgreSQL 数据库加固',
            desc: '适配新版 ssl_groups 参数，保护内网数据库连接免受先截获后解密威胁',
            icon: 'db',
          },
          {
            id: 'rec-ssh',
            href: `${buildCanonicalPath(lang, 'generator')}?os=debian-13&service=openssh&policy=pqc-preferred`,
            title: 'OpenSSH 服务端加固',
            desc: '优先协商 mlkem768x25519-sha256，附带 sshd -t 语法预检指令',
            icon: 'terminal',
          },
          {
            id: 'rec-gm',
            href: `${buildCanonicalPath(lang, 'generator')}?os=openeuler-2403-lts&service=tongsuo-gateway&policy=gm-tlcp`,
            title: '国密 Tongsuo 双证书网关',
            desc: '面向信创与密评场景的 TLCP 双证书及商密混合后量子配置模板',
            icon: 'lock',
          },
        ],
        spotlight: {
          eyebrow: '声明式配置引擎',
          title: '告别错误配置导致服务启动失败',
          desc: '支持 10 类系统 × 10 款服务 × 7 种策略，自动拦截不兼容组合并生成回滚步骤。',
          ctaLabel: '打开完整配置生成器 →',
          ctaHref: buildCanonicalPath(lang, 'generator'),
          tone: 'lime',
        },
      },
      {
        id: 'audit',
        label: '离线审计',
        summary: '零上传主机体检、项目依赖快查与多机对比',
        items: [
          {
            id: 'audit-cli',
            href: buildCanonicalPath(lang, 'audit'),
            title: '离线主机探针工作台',
            desc: '8.7 MB 零依赖静态二进制，不联网直接生成 HTML 与 CycloneDX 1.7 报告',
            badge: '零上传',
            icon: 'cpu',
          },
          {
            id: 'project',
            href: buildCanonicalPath(lang, 'project'),
            title: '项目依赖快查',
            desc: '在浏览器本地解析 go.mod、Cargo.lock、package.json 识别脆弱密码库',
            icon: 'box',
          },
          {
            id: 'fleet',
            href: buildCanonicalPath(lang, 'fleet'),
            title: '多主机资产汇总',
            desc: '纯本地聚合多台服务器审计报告，支持升级前后状态差异对比',
            icon: 'layers',
          },
        ],
        spotlight: {
          eyebrow: '严格隐私边界',
          title: '审计数据 100% 留在你的本地设备',
          desc: '探针在服务器本地写入 0600 权限文件；网页工作台纯前端解析，零云端存储。',
          ctaLabel: '获取离线探针与示例 →',
          ctaHref: buildCanonicalPath(lang, 'audit'),
          tone: 'dark',
        },
      },
      {
        id: 'developers',
        label: '开发者',
        summary: 'MCP 智能体工具、公开 REST 接口与开源仓库',
        items: [
          {
            id: 'mcp',
            href: `${buildCanonicalPath(lang, 'roadmap')}#mcp-server`,
            title: 'MCP 服务与 AI 技能',
            desc: '内置 8 个标准 MCP 工具，支持在 Claude、Cursor 与终端智能体中直接调用',
            badge: 'AI 原生',
            icon: 'code',
          },
          {
            id: 'api-matrix',
            href: '/api/v1/matrix',
            title: '兼容矩阵数据接口',
            desc: 'GET /api/v1/matrix — 返回全量组件后量子兼容数据与版本规则 JSON',
            icon: 'api',
          },
          {
            id: 'api-ver',
            href: '/api/v1/check-version?product=openssl&version=3.5.0',
            title: '组件版本判定接口',
            desc: 'GET /api/v1/check-version — 供流水线实时校验指定版本号就绪状态',
            icon: 'bolt',
          },
          {
            id: 'feeds',
            href: '/feeds/standards.json',
            title: '标准更新订阅源',
            desc: '支持 Atom、RSS 2.0 与 JSON Feed 订阅最新密码学迁移政策变化',
            icon: 'rss',
          },
          {
            id: 'github',
            href: 'https://github.com/web-casa/updatetls',
            title: 'GitHub 开源仓库 ↗',
            desc: 'MIT 许可证完全开源，透明可审计的 Go 1.27 探测引擎与知识库源码',
            external: true,
            icon: 'git',
          },
        ],
        spotlight: {
          eyebrow: '开放基础设施',
          title: '面向自动化流水线与大模型友好设计',
          desc: '全站知识库均提供原生 Markdown 镜像与 /llms.txt 结构化索引。',
          ctaLabel: '查看 /llms.txt 索引 →',
          ctaHref: '/llms.txt',
          tone: 'soft',
        },
      },
    ];
  }

  return [
    {
      id: 'check',
      label: 'Check',
      summary: 'Live public TLS/QUIC probing & browser checks',
      items: [
        {
          id: 'diagnostics',
          href: buildCanonicalPath(lang, ''),
          title: 'Live TLS & QUIC Scanner',
          desc: 'Verify hybrid ML-KEM, pure MLKEM1024, and 8 encrypted protocols live',
          badge: 'Core',
          icon: 'pulse',
        },
        {
          id: 'chrome2027',
          href: buildCanonicalPath(lang, 'chrome-2027'),
          title: 'Chrome 2027 Policy Checker',
          desc: 'Audit verified paths against Chrome Root Store v45 for P-256 CA distrust',
          badge: 'Urgent',
          icon: 'shield',
        },
        {
          id: 'cert-lifecycle',
          href: buildCanonicalPath(lang, 'certificate-readiness'),
          title: 'Certificate Lifecycle (100d / 47d)',
          desc: 'Check SC-081v3 200d → 100d → 47d validity caps & ACME readiness',
          badge: 'New',
          icon: 'clock',
        },
        {
          id: 'browser',
          href: buildCanonicalPath(lang, 'browser'),
          title: 'Browser PQC Check',
          desc: 'Inspect whether your current web browser negotiates hybrid ML-KEM',
          icon: 'globe',
        },
        {
          id: 'march2027',
          href: buildCanonicalPath(lang, 'march-2027'),
          title: 'Will My Site Open in March 2027?',
          desc: '3-second plain-English check for Chrome 164+ P-256 CA errors',
          badge: 'Site Owners',
          icon: 'clock',
        },
        {
          id: 'aiEra',
          href: buildCanonicalPath(lang, 'ai-era-security'),
          title: 'Is My Site Safe in the AI Era?',
          desc: 'Check whether your HTTPS & APIs stop Harvest-Now-Decrypt-Later',
          badge: 'Popular',
          icon: 'lock',
        },
      ],
      spotlight: {
        eyebrow: 'MARCH 15, 2027 DEADLINE',
        title: 'Audit ECDSA P-256 CA Trust Paths',
        desc: 'Wire chains differ from browser-built paths. Inspect every cross-signed path now.',
        ctaLabel: 'Check Your Chain →',
        ctaHref: buildCanonicalPath(lang, 'chrome-2027'),
        tone: 'dark',
      },
    },
    {
      id: 'knowledge',
      label: 'Knowledge',
      summary: 'Structured compatibility docs, matrix & standards',
      items: [
        {
          id: 'docs',
          href: buildCanonicalPath(lang, 'docs'),
          title: 'Knowledge Base (Docs)',
          desc: '65+ bilingual engineering guides on distro backports and build flags',
          badge: 'Featured',
          icon: 'book',
        },
        {
          id: 'legacy-compile-guide',
          href: '/en/docs/guides/legacy-os-custom-openssl/',
          title: 'Legacy OS Isolated Repos & Builds',
          desc: 'Isolated RPM/DEB repos & static OpenSSL 3.5 / AWS-LC / BoringSSL builds on EL8, Debian 12 & Ubuntu 24.04',
          badge: 'Playbook',
          icon: 'sliders',
        },
        {
          id: 'matrix',
          href: buildCanonicalPath(lang, 'matrix'),
          title: 'PQC Compatibility Matrix',
          desc: 'Compare 64 OS distros, crypto libraries, web servers, and runtimes',
          icon: 'grid',
        },
        {
          id: 'observatory',
          href: buildCanonicalPath(lang, 'observatory'),
          title: 'Global TLS Observatory',
          desc: 'Empirical Tranco Top 1,000 PQC & Chrome 2027 open dataset',
          badge: 'New',
          icon: 'pulse',
        },
        {
          id: 'vendors',
          href: buildCanonicalPath(lang, 'vendors'),
          title: 'Cloud Vendor Tracker',
          desc: 'Official PQC roadmaps & live probes for 10 major cloud/CDN vendors',
          badge: 'New',
          icon: 'globe',
        },
        {
          id: 'roadmap',
          href: buildCanonicalPath(lang, 'roadmap'),
          title: 'Standards Tracker',
          desc: 'Track NIST FIPS 203/204, IR 8547, and browser root store milestones',
          icon: 'clock',
        },
        {
          id: 'gm',
          href: buildCanonicalPath(lang, 'gm'),
          title: 'GM / TLCP Hub',
          desc: 'Tongsuo dual-cert TLCP, RFC 8998, and Xinchuang OS readiness reference',
          icon: 'seal',
        },
      ],
      spotlight: {
        eyebrow: 'QUICK DOCS JUMP',
        title: 'Evidence-Driven Version Rules',
        desc: 'Separating library capability, build flags, and verified live handshakes.',
        ctaLabel: 'Explore Docs →',
        ctaHref: buildCanonicalPath(lang, 'docs'),
        tone: 'soft',
        pills: [
          { label: 'Legacy OS Build', href: '/en/docs/guides/legacy-os-custom-openssl/' },
          { label: 'OpenSSL 3.5', href: '/en/docs/libraries/openssl-3-5/' },
          { label: 'Debian 13', href: '/en/docs/distros/debian-13/' },
          { label: 'Nginx', href: '/en/docs/webservers/nginx/' },
        ],
      },
    },
    {
      id: 'upgrade',
      label: 'Upgrade',
      summary: 'Declarative PQC configs with preflight & rollback',
      items: [
        {
          id: 'rec-nginx',
          href: `${buildCanonicalPath(lang, 'generator')}?os=debian-13&service=nginx&policy=pqc-preferred`,
          title: 'Nginx PQC Preferred',
          desc: 'Enable X25519MLKEM768 on OpenSSL 3.5 with safe classical fallback',
          badge: 'Verified',
          icon: 'sliders',
        },
        {
          id: 'rec-caddy',
          href: `${buildCanonicalPath(lang, 'generator')}?os=ubuntu-2404&service=caddy&policy=pqc-preferred`,
          title: 'Caddy Zero-Compile PQC',
          desc: 'Native Go 1.24+ hybrid ML-KEM over both HTTPS and HTTP/3 QUIC',
          icon: 'bolt',
        },
        {
          id: 'rec-pg',
          href: `${buildCanonicalPath(lang, 'generator')}?os=debian-13&service=postgresql&policy=pqc-preferred`,
          title: 'PostgreSQL TLS Hardening',
          desc: 'Configure ssl_groups for hybrid post-quantum database transport',
          icon: 'db',
        },
        {
          id: 'rec-ssh',
          href: `${buildCanonicalPath(lang, 'generator')}?os=debian-13&service=openssh&policy=pqc-preferred`,
          title: 'OpenSSH Server Hardening',
          desc: 'Prioritize mlkem768x25519-sha256 with sshd -t preflight checks',
          icon: 'terminal',
        },
        {
          id: 'rec-gm',
          href: `${buildCanonicalPath(lang, 'generator')}?os=openeuler-2403-lts&service=tongsuo-gateway&policy=gm-tlcp`,
          title: 'Tongsuo GM/TLCP Gateway',
          desc: 'Dual-certificate TLCP 1.1 and hybrid SM2+ML-KEM policy templates',
          icon: 'lock',
        },
      ],
      spotlight: {
        eyebrow: 'CRASH-GUARD ENGINE',
        title: 'Never Ship a Broken TLS Config',
        desc: '10 OS profiles × 10 services × 7 policies with automated incompatibility guards.',
        ctaLabel: 'Open Config Generator →',
        ctaHref: buildCanonicalPath(lang, 'generator'),
        tone: 'lime',
      },
    },
    {
      id: 'audit',
      label: 'Audit',
      summary: 'Zero-upload static host probe, SBOM/CBOM & fleet diff',
      items: [
        {
          id: 'audit-cli',
          href: buildCanonicalPath(lang, 'audit'),
          title: 'Offline Host CLI Workbench',
          desc: '8.7 MB static Go binary emitting local HTML & CycloneDX 1.7 CBOM',
          badge: '0 Telemetry',
          icon: 'cpu',
        },
        {
          id: 'project',
          href: buildCanonicalPath(lang, 'project'),
          title: 'Dependency Quick Check',
          desc: 'Inspect go.mod, Cargo.lock, and package.json locally in your browser',
          icon: 'box',
        },
        {
          id: 'fleet',
          href: buildCanonicalPath(lang, 'fleet'),
          title: 'Multi-Host Fleet Rollup',
          desc: 'Aggregate offline host reports locally with Before/After Diff tracking',
          icon: 'layers',
        },
      ],
      spotlight: {
        eyebrow: 'AIR-GAPPED READY',
        title: '100% Local Audit Processing',
        desc: 'Reports stay on your machine with 0600 permissions and browser-only parsing.',
        ctaLabel: 'Open CLI Workbench →',
        ctaHref: buildCanonicalPath(lang, 'audit'),
        tone: 'dark',
      },
    },
    {
      id: 'developers',
      label: 'Developers',
      summary: 'MCP server, JSON REST APIs, feeds & source code',
      items: [
        {
          id: 'mcp',
          href: `${buildCanonicalPath(lang, 'roadmap')}#mcp-server`,
          title: 'MCP Server & AI Skill',
          desc: '8 built-in MCP tools for Claude, Cursor, and coding agents',
          badge: 'AI Native',
          icon: 'code',
        },
        {
          id: 'api-matrix',
          href: '/api/v1/matrix',
          title: 'Matrix API (/api/v1/matrix)',
          desc: 'Machine-readable compatibility catalog and semver range rules',
          icon: 'api',
        },
        {
          id: 'api-ver',
          href: '/api/v1/check-version?product=openssl&version=3.5.0',
          title: 'Version Check API',
          desc: 'Deterministic CI gate endpoint for package version readiness checks',
          icon: 'bolt',
        },
        {
          id: 'feeds',
          href: '/feeds/standards.json',
          title: 'Standards Feeds',
          desc: 'Subscribe via Atom, RSS 2.0, or JSON Feed for policy updates',
          icon: 'rss',
        },
        {
          id: 'github',
          href: 'https://github.com/web-casa/updatetls',
          title: 'GitHub Repository ↗',
          desc: 'MIT-licensed Go 1.27 engine, Starlight docs, and verification lab',
          external: true,
          icon: 'git',
        },
      ],
      spotlight: {
        eyebrow: 'AGENT-READY DOCS',
        title: 'Built for CI & LLM Agents',
        desc: 'Every docs page ships a clean .md twin alongside /llms.txt.',
        ctaLabel: 'View /llms.txt →',
        ctaHref: '/llms.txt',
        tone: 'soft',
      },
    },
  ];
}
