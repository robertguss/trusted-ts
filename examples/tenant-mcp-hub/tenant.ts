const MAX_INDEXED = 1_000_000_000;

export type TenantRawBrand = { readonly __label?: "tenant_raw" };
export type TenantRawSecret = string & TenantRawBrand;

export interface StoredDoc {
  readonly docId: number;
  readonly title: string;
  readonly primaryTag: string;
  readonly secondaryTag: string;
  readonly redactedSecret: string;
}

export type TenantCmd =
  | {
      readonly op: "upsert_doc";
      readonly tenantId: string;
      readonly title: string;
      readonly tags: string[];
      readonly rawSecret?: TenantRawSecret;
    }
  | {
      readonly op: "search_docs";
      readonly tenantId: string;
      readonly queryTag: string;
    }
  | {
      readonly op: "tenant_stats";
      readonly tenantId: string;
    };

export interface RankedDoc {
  readonly docId: number;
  readonly title: string;
  readonly score: number;
  readonly redactedSecret: string;
}

export interface TenantReply {
  readonly ok: boolean;
  readonly error?: string;
  readonly tenantId: string;
  readonly docCount: number;
  readonly totalIndexed: number;
  readonly uniqueTags: number;
  readonly retentionTier: number;
  readonly matches?: RankedDoc[];
  readonly latestDoc?: StoredDoc;
}

export interface TenantState {
  totalIndexed: number;
  nextDocId: number;
}

export type PeerIn = {
  readonly from: "peer";
  readonly peer: string;
  readonly msg: TenantCmd;
};

export const start: TenantState = {
  totalIndexed: 0,
  nextDocId: 1,
};

export function invariant(state: TenantState): boolean {
  return (
    Number.isInteger(state.totalIndexed) &&
    Number.isInteger(state.nextDocId) &&
    state.totalIndexed >= 0 &&
    state.totalIndexed <= MAX_INDEXED &&
    state.nextDocId === state.totalIndexed + 1
  );
}

/** @sanitizer */
export function sanitizeTenantSecret(secret: TenantRawSecret, tenantId: string): string {
  return `redacted:${tenantId}:${secret.length}c`;
}

export function normalizeTagToken(raw: string): string {
  return raw.trim().toLowerCase();
}

export function computeRetentionTier(totalIndexed: number): number {
  let tier = 0;
  do {
    tier += 1;
  } while (tier < 2 && totalIndexed >= 10);
  return tier;
}

export function extractDocTags(rawTags: string[]): {
  readonly primaryTag: string;
  readonly secondaryTag: string;
  readonly uniqueTags: number;
} {
  const t0 = rawTags.length > 0 ? normalizeTagToken(rawTags[0] ?? "") : "";
  const t1 = rawTags.length > 1 ? normalizeTagToken(rawTags[1] ?? "") : "";
  const tagMap = new Map<string, boolean>();
  tagMap.set(t0, true);
  tagMap.set(t1, true);
  tagMap.delete("");
  return {
    primaryTag: t0,
    secondaryTag: t1,
    uniqueTags: tagMap.size,
  };
}

type DocRequest =
  | { store: "tenant_docs"; op: "put"; key: string; value: string }
  | { store: "tenant_docs"; op: "list"; prefix: string; limit: number; includeValues: boolean };

interface Caps {
  kv(req: DocRequest): Promise<
    { ok: { existed: boolean } | { keys: string[]; entries?: [string, string][] } } | { error: string }
  >;
}

function rankStoredDoc(raw: string, needle: string): string {
  try {
    const doc: StoredDoc | null = JSON.parse(raw);
    if (doc === null || typeof doc !== "object" || Array.isArray(doc)) {
      return "";
    }
    const score = (doc.primaryTag === needle ? 10 : 0) + (doc.secondaryTag === needle ? 5 : 0);
    if (score === 0 || typeof doc.docId !== "number" || typeof doc.title !== "string"
        || typeof doc.redactedSecret !== "string") {
      return "";
    }
    return JSON.stringify({ docId: doc.docId, title: doc.title, score, redactedSecret: doc.redactedSecret });
  } catch {
    return "";
  }
}

export function searchStoredDocs(entries: [string, string][], queryTag: string): RankedDoc[] {
  const needle = normalizeTagToken(queryTag);
  if (needle.length === 0) {
    return [];
  }
  let json = "[";
  const count = Math.min(entries.length, 1000);
  /** @invariant Number.isInteger(i) && i >= 0 && i <= count */
  for (let i = 0; i < count; i++) {
    const ranked = rankStoredDoc(entries[i]?.[1] ?? "", needle);
    if (ranked.length > 0) {
      json += ranked + ",";
    }
  }
  if (json.length === 1) {
    return [];
  }
  try {
    const docs: RankedDoc[] = JSON.parse(json.slice(0, -1) + "]");
    return Array.isArray(docs) ? docs : [];
  } catch {
    return [];
  }
}

function status(state: TenantState, tenantId: string, error?: string): TenantReply {
  const reply: TenantReply = {
    ok: error === undefined, tenantId, docCount: state.totalIndexed,
    totalIndexed: state.totalIndexed, uniqueTags: state.totalIndexed,
    retentionTier: computeRetentionTier(state.totalIndexed),
  };
  return error === undefined ? reply : { ...reply, error };
}

export async function handle(
  state: TenantState,
  envelope: PeerIn,
  caps: Caps,
): Promise<[TenantState, { readonly reply: TenantReply }]> {
  const cmd = envelope.msg;
  const prefix = `${cmd.tenantId}:`;
  if (cmd.op === "upsert_doc") {
    if (cmd.title.trim().length === 0 || state.totalIndexed >= MAX_INDEXED) {
      const error = cmd.title.trim().length === 0 ? "empty_title" : "tenant_index_limit";
      return [state, { reply: status(state, cmd.tenantId, error) }];
    }
    const tagInfo = extractDocTags(cmd.tags);
    const redactedSecret = cmd.rawSecret !== undefined
      ? sanitizeTenantSecret(cmd.rawSecret, cmd.tenantId)
      : `redacted:${cmd.tenantId}:none`;
    const doc: StoredDoc = {
      docId: state.nextDocId, title: cmd.title,
      primaryTag: tagInfo.primaryTag, secondaryTag: tagInfo.secondaryTag, redactedSecret,
    };
    const key = prefix + `0000000000${doc.docId}`.slice(-10);
    const saved = await caps.kv({ store: "tenant_docs", op: "put", key, value: JSON.stringify(doc) });
    if ("error" in saved) {
      return [state, { reply: status(state, cmd.tenantId, saved.error) }];
    }
    const nextTotal = state.totalIndexed + 1;
    const next: TenantState = { totalIndexed: nextTotal, nextDocId: nextTotal + 1 };
    const reply: TenantReply = {
      ...status(next, cmd.tenantId), latestDoc: doc, uniqueTags: tagInfo.uniqueTags,
    };
    return [next, { reply }];
  }
  if (cmd.op === "search_docs") {
    const listed = await caps.kv({ store: "tenant_docs", op: "list", prefix, limit: 1000, includeValues: true });
    if ("error" in listed) {
      return [state, { reply: status(state, cmd.tenantId, listed.error) }];
    }
    const entries = "entries" in listed.ok ? listed.ok.entries ?? [] : [];
    const matches = searchStoredDocs(entries, cmd.queryTag);
    const reply: TenantReply = { ...status(state, cmd.tenantId), uniqueTags: matches.length, matches };
    return [state, { reply }];
  }
  return [state, { reply: status(state, cmd.tenantId) }];
}
