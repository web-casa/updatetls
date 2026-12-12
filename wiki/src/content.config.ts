import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';
import { docsLoader, i18nLoader } from '@astrojs/starlight/loaders';
import { docsSchema, i18nSchema } from '@astrojs/starlight/schema';
import { KINDS, STATUSES, EVIDENCE, RELATIONS } from './lib/wiki/vocab.mjs';

const wikiFields = z.object({
	id: z.string().regex(/^[a-z0-9]+(-[a-z0-9]+)*$/).optional(),
	kind: z.enum(KINDS).optional(),
	status: z.enum(STATUSES).optional(),
	topic: z.string().optional(),
	summary: z.string().optional(),
	evidence: z.enum(EVIDENCE).optional(),
	aliases: z.array(z.coerce.string()).default([]),
	lastReviewed: z.coerce.date().optional(),
	upstreamCheckedAt: z.coerce.date().optional(),
	reviewEvery: z.number().int().positive().optional(),
	translatedFrom: z.coerce.date().optional(),
	relations: z.array(z.object({ type: z.enum(RELATIONS), target: z.string() })).default([]),
	sources: z.array(z.string()).default([]),
	gotcha: z.string().optional(),
	upgradePath: z.string().optional(),
	pqcStatus: z.string().optional(),
	verificationTier: z.string().optional(),
	runtimeTestRequired: z.boolean().optional(),
	minPqcVersion: z.coerce.string().optional(),
	defaultEnabledVersion: z.coerce.string().optional(),
	verifyCommand: z.string().optional(),
	versionCommand: z.string().optional(),
	productFamily: z.string().optional(),
	capabilities: z.record(z.string(), z.any()).optional(),
	identifiers: z.record(z.string(), z.any()).optional(),
	distroRows: z.array(z.any()).optional(),
	versionRanges: z.record(z.string(), z.any()).optional(),
	generatorPreset: z.object({ os: z.string(), service: z.string() }).optional(),
	noindex: z.boolean().default(false),
});

export const collections = {
	docs: defineCollection({ loader: docsLoader(), schema: docsSchema({ extend: wikiFields }) }),
	i18n: defineCollection({ loader: i18nLoader(), schema: i18nSchema() }),
};
