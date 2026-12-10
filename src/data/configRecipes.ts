import {
  LAB_VERIFIED_ENTRIES,
  OS_PROFILES,
  POLICY_PROFILES,
  RECIPE_TEMPLATE_VERSION,
  SERVICE_TEMPLATES,
  TLS_RULES_VERSION,
  TOPOLOGY_DEFS,
  findVerifiedLabEntries,
  renderRecipeStrict,
  type CapabilityState,
  type CheckStatus,
  type ConfigRecipeResult,
  type DiffLine,
  type LabCheckResult,
  type OSProfile,
  type PolicyId,
  type PolicyProfile,
  type RecipeArtifact,
  type ServiceTemplate,
  type TopologyDef,
  type VerifiedLabEntry,
} from '../lib/recipeEngine';

export {
  LAB_VERIFIED_ENTRIES,
  RECIPE_TEMPLATE_VERSION,
  TLS_RULES_VERSION,
  findVerifiedLabEntries,
  renderRecipeStrict,
  type CapabilityState,
  type CheckStatus,
  type ConfigRecipeResult,
  type DiffLine,
  type LabCheckResult,
  type OSProfile,
  type PolicyId,
  type PolicyProfile,
  type RecipeArtifact,
  type ServiceTemplate,
  type TopologyDef,
  type VerifiedLabEntry,
};

export const GENERATOR_POLICY_OPTIONS: PolicyProfile[] = POLICY_PROFILES;
export const GENERATOR_OS_OPTIONS: OSProfile[] = OS_PROFILES;
export const GENERATOR_SERVICE_OPTIONS = SERVICE_TEMPLATES.map((s) => ({
  id: s.id,
  label: s.label.en,
  labelBilingual: s.label,
  tlsStack: s.tlsStack,
  wikiSlug: s.wikiSlug,
  supportsStrictPqc: s.supportsStrictPqc,
}));
export const GENERATOR_TOPOLOGY_OPTIONS = TOPOLOGY_DEFS.map((t) => ({
  id: t.id,
  label: t.label.en,
  labelBilingual: t.label,
}));

// UI-friendly wrapper retaining backward-compatible fallback on unknown query params.
// Strict consumers (API, CLI, MCP, tests) must call renderRecipeStrict directly.
export function buildConfigRecipe(
  osId: string,
  serviceId: string,
  topologyId: string,
  policyId: string = 'pqc-preferred',
  lang: 'en' | 'zh' = 'en'
): ConfigRecipeResult {
  const safeOs = OS_PROFILES.some((o) => o.id === osId) ? osId : OS_PROFILES[0].id;
  const safeSvc = SERVICE_TEMPLATES.some((s) => s.id === serviceId) ? serviceId : 'nginx';
  const safeTopo = TOPOLOGY_DEFS.some((t) => t.id === topologyId) ? topologyId : 'direct';
  const safePol = POLICY_PROFILES.some((p) => p.id === policyId) ? policyId : 'pqc-preferred';
  return renderRecipeStrict({
    os: safeOs,
    service: safeSvc,
    topology: safeTopo,
    policy: safePol,
    lang,
  });
}
