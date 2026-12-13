export type ObservatoryRowTone = 'safe' | 'warn' | 'danger' | 'unknown';

export interface ObservatorySampleLike {
  isHybridMlKem?: boolean;
  isPureMlKem?: boolean;
  negotiatedGroup?: string;
  chrome2027Status?: string;
  tlcpStatus?: string;
}

export interface ObservatoryToneResult {
  tone: ObservatoryRowTone;
  badgeText: { zh: string; en: string };
}

const CHROME2027_CLEAR_SET = new Set(['not_affected_verified', 'constrained_verified']);
const CHROME2027_AFFECTED_SET = new Set(['affected_all_paths', 'affected_partial_paths', 'observed_p256_ca']);

/**
 * Exhaustive, evidence-based 3-tone + unknown truth table aligned with the main UpdateTLS scanner:
 * - safe (green): observed hybrid/pure ML-KEM key exchange AND verified clear of Chrome 2027 P-256 CA distrust
 * - danger (red): Chrome 2027 affected (all paths, partial paths, or observed P-256 CA), with dual-risk callout when classical
 * - warn (orange): classical key exchange observed while Chrome 2027 is verified clear
 * - unknown (neutral): incomplete or unverified evidence (never promoted to green/orange)
 */
export function classifyObservatorySampleTone(sample: ObservatorySampleLike): ObservatoryToneResult {
  const hasPqc = Boolean(sample.isHybridMlKem || sample.isPureMlKem);
  const hasGroup = Boolean(sample.negotiatedGroup && sample.negotiatedGroup !== 'unknown');
  const c27 = sample.chrome2027Status || 'unknown';
  const isClear = CHROME2027_CLEAR_SET.has(c27);
  const isAffected = CHROME2027_AFFECTED_SET.has(c27);

  if (isAffected) {
    if (!hasPqc) {
      return {
        tone: 'danger',
        badgeText: {
          zh: c27 === 'affected_partial_paths' ? '传统加密 · 部分路径受影响' : '双重风险',
          en: c27 === 'affected_partial_paths' ? 'Classical · Partial C27' : 'Dual Risk',
        },
      };
    }
    return {
      tone: 'danger',
      badgeText: {
        zh: c27 === 'affected_partial_paths' ? 'PQC · 部分路径受影响' : 'Chrome 2027 风险',
        en: c27 === 'affected_partial_paths' ? 'PQC · Partial C27' : 'Chrome 2027 Risk',
      },
    };
  }

  if (hasPqc && isClear) {
    return {
      tone: 'safe',
      badgeText: { zh: 'PQC 安全', en: 'PQC Ready' },
    };
  }

  if (!hasPqc && hasGroup && isClear) {
    return {
      tone: 'warn',
      badgeText: { zh: '仅传统加密', en: 'Classical Only' },
    };
  }

  return {
    tone: 'unknown',
    badgeText: { zh: '待核验', en: 'Unverified' },
  };
}

export function formatChrome2027Label(status: string | undefined, isZh: boolean): { text: string; tone: ObservatoryRowTone } {
  switch (status) {
    case 'not_affected_verified':
      return { text: isZh ? '未受影响' : 'Verified Clear', tone: 'safe' };
    case 'constrained_verified':
      return { text: isZh ? '受限合规' : 'Constrained Clear', tone: 'safe' };
    case 'affected_all_paths':
      return { text: isZh ? '全路径受影响' : 'All Paths Affected', tone: 'danger' };
    case 'affected_partial_paths':
      return { text: isZh ? '部分路径受影响' : 'Partial Paths Affected', tone: 'danger' };
    case 'observed_p256_ca':
      return { text: isZh ? '观测到 P-256 根' : 'P-256 CA Observed', tone: 'danger' };
    default:
      return { text: isZh ? '未验证' : 'Unknown', tone: 'unknown' };
  }
}

export function formatCategoryLabel(cat: string, isZh: boolean): string {
  const map: Record<string, { zh: string; en: string }> = {
    cloud_cdn: { zh: '云厂商与 CDN', en: 'Cloud & CDN' },
    internet_ai: { zh: '互联网与大模型 AI', en: 'Internet & AI' },
    finance: { zh: '银行与金融支付', en: 'Finance & Banking' },
    ecommerce_logistics: { zh: '电商、出行与物流', en: 'E-Commerce & Travel' },
    gov_public: { zh: '政务与公共服务', en: 'Government & Public' },
    edu_research: { zh: '高校与科研镜像', en: 'Education & Research' },
    media_telecom: { zh: '媒体与三大运营商', en: 'Media & Telecom' },
    enterprise_dev: { zh: '企业科技、车企与开源', en: 'Enterprise, Auto & OSS' },
    cn_tranco_general: { zh: 'Tranco 高排名 .cn 综合', en: 'Tranco High-Rank .cn' },
  };
  const hit = map[cat];
  if (!hit) return cat;
  return isZh ? hit.zh : hit.en;
}

export const TLCP_OBSERVED_STATUS = 'observed_server_hello' as const;

export function isTlcpServerHelloObserved(status?: string | null): boolean {
  return status === TLCP_OBSERVED_STATUS;
}

export function formatTlcpLabel(status: string | undefined, isZh: boolean): { text: string; tone: ObservatoryRowTone } {
  switch (status) {
    case TLCP_OBSERVED_STATUS:
      return { text: isZh ? '观测到 TLCP 1.1' : 'TLCP ServerHello', tone: 'safe' };
    case 'rejected_or_closed':
      return { text: isZh ? '未响应 TLCP' : 'No TLCP', tone: 'unknown' };
    case 'probe_failed':
      return { text: isZh ? '探测超时' : 'Probe Failed', tone: 'unknown' };
    default:
      return { text: '—', tone: 'unknown' };
  }
}
