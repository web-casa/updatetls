import type { Lang } from '../i18n/config';
import rawMatrixDataset from '../../data/pqc-matrix.json';

export type MatrixStatus = 'default' | 'capable' | 'partial' | 'unsupported';
export type MatrixCategory = 'distro' | 'library' | 'webserver' | 'ssh-proxy' | 'runtime-db' | 'edge-client';
export type VerificationTier = 'live_tested_ovh_pve' | 'live_tested_ci' | 'upstream_documented';

export interface LocalizedText {
  en: string;
  zh: string;
}

export interface DistroRow {
  target: string;
  version: string;
  status: MatrixStatus;
  note: LocalizedText;
}

export interface MatrixDimensions {
  systemOpenSSL: MatrixStatus;
  openSSH: MatrixStatus;
  runtimeGoRust: MatrixStatus;
  webServerDefault: MatrixStatus;
  distroBackports: string;
}

export interface MatrixIdentifiers {
  cpe?: string;
  repology?: string;
  purl?: string;
  packages?: string[];
}

export interface MatrixItem {
  slug: string;
  docPath?: string;
  name: string;
  category: MatrixCategory;
  status: MatrixStatus;
  verificationTier: VerificationTier;
  runtimeTestRequired: boolean;
  minPqcVersion: string;
  defaultEnabledVersion: string;
  versionCommand?: string;
  identifiers?: MatrixIdentifiers;
  dimensions?: MatrixDimensions;
  capabilities: {
    mlKemTls: string;
    mlDsaSig: string;
    x509MlDsa: string;
    mtcSupport: string;
  };
  summary: LocalizedText;
  gotcha: LocalizedText;
  upgradePath: LocalizedText;
  verifyCommand: string;
  generatorPreset?: { os: string; service: string };
  distroRows: DistroRow[];
  evidence: {
    source: string;
    url: string;
    verifiedAt: string;
    humanVerifiedAt?: string;
    upstreamCheckedAt?: string;
  };
}

export const MATRIX_DATA_VERSION: string = rawMatrixDataset.dataVersion;
export const MATRIX_UPDATED_AT: string = rawMatrixDataset.updatedAt;
export const MATRIX_HUMAN_VERIFIED_AT: string = (rawMatrixDataset as { humanVerifiedAt?: string }).humanVerifiedAt ?? rawMatrixDataset.updatedAt;
export const MATRIX_UPSTREAM_CHECKED_AT: string = (rawMatrixDataset as { upstreamCheckedAt?: string }).upstreamCheckedAt ?? rawMatrixDataset.updatedAt;
export const MATRIX_ITEMS: MatrixItem[] = rawMatrixDataset.items as MatrixItem[];

export function getMatrixItem(slug: string): MatrixItem | undefined {
  return MATRIX_ITEMS.find((item) => item.slug === slug);
}

export function docHrefForItem(item: MatrixItem, lang: Lang): string {
  const fallback = `${item.category === 'distro' ? 'distros' : item.category === 'library' ? 'libraries' : item.category === 'webserver' ? 'webservers' : item.category === 'ssh-proxy' ? 'ssh-proxies' : item.category === 'runtime-db' ? 'runtimes-dbs' : 'edge-clients'}/${item.slug}`;
  const clean = (item.docPath ?? fallback).replace(/^\/+|\/+$/g, '').replace(/^docs\/?/, '');
  return `/${lang}/docs/${clean}/`;
}

export function categoryLabel(category: MatrixCategory, lang: Lang): string {
  const map: Record<MatrixCategory, LocalizedText> = {
    distro: { en: 'Linux Distros', zh: 'Linux 发行版' },
    library: { en: 'Crypto Libraries', zh: '密码学库' },
    webserver: { en: 'Web Servers', zh: 'Web 服务端' },
    'ssh-proxy': { en: 'SSH & Network', zh: 'SSH / 代理 / VPN' },
    'runtime-db': { en: 'DB & Runtimes', zh: '数据库与运行时' },
    'edge-client': { en: 'CDN & Browsers', zh: 'CDN 与浏览器' },
  };
  return map[category]?.[lang] ?? category;
}

export function statusLabel(status: MatrixStatus, lang: Lang): string {
  const map: Record<MatrixStatus, LocalizedText> = {
    default: { en: 'Default Enabled', zh: '默认启用' },
    capable: { en: 'Capable (Config/Build)', zh: '具备能力（需配置/构建）' },
    partial: { en: 'Partial / Interim PQC', zh: '部分 / 过渡态支持' },
    unsupported: { en: 'Unsupported in Stock', zh: '默认仓库不支持' },
  };
  return map[status]?.[lang] ?? status;
}

export function verificationLabel(tier: VerificationTier, lang: Lang): string {
  if (tier === 'live_tested_ovh_pve') {
    return lang === 'zh' ? '✓ 真机实测验证' : '✓ Live-Tested (OVH-PVE)';
  }
  if (tier === 'live_tested_ci') {
    return lang === 'zh' ? '✓ 实编实测验证 (CI / Docker)' : '✓ Live-Tested (CI / Docker)';
  }
  return lang === 'zh' ? '官方文档核验' : 'Upstream Documented';
}
