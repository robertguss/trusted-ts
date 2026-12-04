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
  latestDoc: StoredDoc | null;
  previousDoc: StoredDoc | null;
  totalIndexed: number;
  nextDocId: number;
}

export type PeerIn = {
  readonly from: "peer";
  readonly peer: string;
  readonly msg: TenantCmd;
};

export const start: TenantState = {
  latestDoc: null,
  previousDoc: null,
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

export function rankWindowDocs(docs: StoredDoc[], queryTag: string): RankedDoc[] {
  const needle = normalizeTagToken(queryTag);
  if (needle.length === 0) {
    return [];
  }
  return docs
    .map((doc: StoredDoc): RankedDoc => {
      const score =
        (doc.primaryTag === needle ? 10 : 0) + (doc.secondaryTag === needle ? 5 : 0);
      return {
        docId: doc.docId,
        title: doc.title,
        score,
        redactedSecret: doc.redactedSecret,
      };
    })
    .filter((item: RankedDoc): boolean => item.score > 0);
}

/**
 * Isolated per-tenant document index & sanitizer pool actor (`tenant:<slug>`).
 */
export function handle(
  state: TenantState,
  envelope: PeerIn,
): [TenantState, { readonly reply: TenantReply }] {
  const cmd = envelope.msg;
  const docCount = (state.latestDoc !== null ? 1 : 0) + (state.previousDoc !== null ? 1 : 0);

  if (cmd.op === "upsert_doc") {
    if (cmd.title.trim().length === 0 || state.totalIndexed >= MAX_INDEXED) {
      return [
        state,
        {
          reply: {
            ok: false,
            error: cmd.title.trim().length === 0 ? "empty_title" : "tenant_index_limit",
            tenantId: cmd.tenantId,
            docCount,
            totalIndexed: state.totalIndexed,
            uniqueTags: 0,
            retentionTier: computeRetentionTier(state.totalIndexed),
          },
        },
      ];
    }
    const tagInfo = extractDocTags(cmd.tags);
    const redactedSecret =
      cmd.rawSecret !== undefined
        ? sanitizeTenantSecret(cmd.rawSecret, cmd.tenantId)
        : `redacted:${cmd.tenantId}:none`;
    const doc: StoredDoc = {
      docId: state.nextDocId,
      title: cmd.title,
      primaryTag: tagInfo.primaryTag,
      secondaryTag: tagInfo.secondaryTag,
      redactedSecret,
    };
    const nextTotal = state.totalIndexed + 1;
    const nextState: TenantState = {
      latestDoc: doc,
      previousDoc: state.latestDoc,
      totalIndexed: nextTotal,
      nextDocId: nextTotal + 1,
    };
    const nextCount = nextState.previousDoc !== null ? 2 : 1;
    return [
      nextState,
      {
        reply: {
          ok: true,
          tenantId: cmd.tenantId,
          docCount: nextCount,
          totalIndexed: nextState.totalIndexed,
          uniqueTags: tagInfo.uniqueTags,
          retentionTier: computeRetentionTier(nextState.totalIndexed),
          latestDoc: doc,
        },
      },
    ];
  }

  if (cmd.op === "search_docs") {
    const windowDocs: StoredDoc[] =
      state.latestDoc !== null && state.previousDoc !== null
        ? [state.latestDoc, state.previousDoc]
        : state.latestDoc !== null
          ? [state.latestDoc]
          : [];
    const matches = rankWindowDocs(windowDocs, cmd.queryTag);
    return [
      state,
      {
        reply: {
          ok: true,
          tenantId: cmd.tenantId,
          docCount,
          totalIndexed: state.totalIndexed,
          uniqueTags: matches.length,
          retentionTier: computeRetentionTier(state.totalIndexed),
          matches,
        },
      },
    ];
  }

  return [
    state,
    {
      reply: {
        ok: true,
        tenantId: cmd.tenantId,
        docCount,
        totalIndexed: state.totalIndexed,
        uniqueTags: docCount,
        retentionTier: computeRetentionTier(state.totalIndexed),
      },
    },
  ];
}
