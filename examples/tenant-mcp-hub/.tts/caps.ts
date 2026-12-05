export const TTS_MANIFEST_SHA256 = "f82176fe8ecb44bacd6596cbf886515ed114afdbd2692d271b2452385564c8ad";
export type ListenHeader = [string, string];
export interface ListenInText { readonly from: "listen"; readonly listener: string; readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"; readonly path: string; readonly headers: ListenHeader[]; readonly body: string; }
export interface HttpTextOut { readonly status: number; readonly headers: ListenHeader[]; readonly body: string; }
export type KvOk = { readonly value: string | null } | { readonly existed: boolean } | { readonly inserted: boolean; readonly current: string } | { readonly swapped: boolean; readonly current: string | null } | { readonly keys: string[]; readonly entries?: [string, string][] };
export type KvAns = { readonly ok: KvOk } | { readonly error: string };
export type CryptoKeylessReq = { readonly op: "sha256"; readonly data: string } | { readonly op: "ctEqual"; readonly a: string; readonly b: string };
export type CryptoAns = { readonly ok: { readonly hex: string; readonly base64: string } | { readonly valid: boolean } } | { readonly error: string };
export type HttpJson = null | boolean | number | string | HttpJson[] | { [key: string]: HttpJson };
export type HttpCapAns = { readonly ok: { readonly status: number; readonly headers: ListenHeader[]; readonly body: HttpJson } } | { readonly error: string };
export type TimerAns = { readonly ok: true } | { readonly error: string };
export type BoxTextAns = { readonly ok: string } | { readonly error: string; readonly code?: string; readonly text?: string };
export type PeerTextAns = { readonly ok: string } | { readonly error: string };
export type TenantPeerRequest = TenantPeerRequestShape4;
type TenantPeerRequestShape4 = TenantPeerRequestShape6 | TenantPeerRequestShape15 | TenantPeerRequestShape19;
type TenantPeerRequestShape6 = { readonly "op": TenantPeerRequestShape7; readonly "tenantId": TenantPeerRequestShape8; readonly "title": TenantPeerRequestShape9; readonly "tags": TenantPeerRequestShape10; readonly "rawSecret"?: TenantPeerRequestShape12; };
type TenantPeerRequestShape7 = "upsert_doc";
type TenantPeerRequestShape8 = string;
type TenantPeerRequestShape9 = string;
type TenantPeerRequestShape10 = TenantPeerRequestShape11[];
type TenantPeerRequestShape11 = string;
type TenantPeerRequestShape12 = (string) & { readonly __label?: "tenant_raw" };
type TenantPeerRequestShape15 = { readonly "op": TenantPeerRequestShape16; readonly "tenantId": TenantPeerRequestShape17; readonly "queryTag": TenantPeerRequestShape18; };
type TenantPeerRequestShape16 = "search_docs";
type TenantPeerRequestShape17 = string;
type TenantPeerRequestShape18 = string;
type TenantPeerRequestShape19 = { readonly "op": TenantPeerRequestShape20; readonly "tenantId": TenantPeerRequestShape21; };
type TenantPeerRequestShape20 = "tenant_stats";
type TenantPeerRequestShape21 = string;
export type TenantPeerReply = TenantPeerReplyShape6;
type TenantPeerReplyShape6 = { readonly "ok": TenantPeerReplyShape8; readonly "error"?: TenantPeerReplyShape9; readonly "tenantId": TenantPeerReplyShape10; readonly "docCount": TenantPeerReplyShape11; readonly "totalIndexed": TenantPeerReplyShape12; readonly "uniqueTags": TenantPeerReplyShape13; readonly "retentionTier": TenantPeerReplyShape14; readonly "matches"?: TenantPeerReplyShape15; readonly "latestDoc"?: TenantPeerReplyShape22; };
type TenantPeerReplyShape8 = boolean;
type TenantPeerReplyShape9 = string;
type TenantPeerReplyShape10 = string;
type TenantPeerReplyShape11 = number;
type TenantPeerReplyShape12 = number;
type TenantPeerReplyShape13 = number;
type TenantPeerReplyShape14 = number;
type TenantPeerReplyShape15 = TenantPeerReplyShape16[];
type TenantPeerReplyShape16 = { readonly "docId": TenantPeerReplyShape18; readonly "title": TenantPeerReplyShape19; readonly "score": TenantPeerReplyShape20; readonly "redactedSecret": TenantPeerReplyShape21; };
type TenantPeerReplyShape18 = number;
type TenantPeerReplyShape19 = string;
type TenantPeerReplyShape20 = number;
type TenantPeerReplyShape21 = string;
type TenantPeerReplyShape22 = { readonly "docId": TenantPeerReplyShape24; readonly "title": TenantPeerReplyShape25; readonly "primaryTag": TenantPeerReplyShape26; readonly "secondaryTag": TenantPeerReplyShape27; readonly "redactedSecret": TenantPeerReplyShape28; };
type TenantPeerReplyShape24 = number;
type TenantPeerReplyShape25 = string;
type TenantPeerReplyShape26 = string;
type TenantPeerReplyShape27 = string;
type TenantPeerReplyShape28 = string;
export type HubKvStore = "hub_tenants";
export type HubKvReq =
  | { readonly store: HubKvStore; readonly op: "get" | "delete"; readonly key: string }
  | { readonly store: HubKvStore; readonly op: "put" | "putIfAbsent"; readonly key: string; readonly value: string; readonly ttlMs?: number }
  | { readonly store: HubKvStore; readonly op: "cas"; readonly key: string; readonly expected: string | null; readonly value: string; readonly ttlMs?: number }
  | { readonly store: HubKvStore; readonly op: "list"; readonly prefix?: string; readonly limit?: number; readonly includeValues?: boolean };
export type HubPeerTarget = `tenant:${string}`;
export interface HubCaps {
  kv(req: HubKvReq): Promise<KvAns>;
  crypto(req: CryptoKeylessReq): Promise<CryptoAns>;
  peer(to: `tenant:${string}`, msg: TenantPeerRequest): Promise<{ readonly ok: TenantPeerReply } | { readonly error: string }>;
}
export type TenantKvStore = "tenant_docs";
export type TenantKvReq =
  | { readonly store: TenantKvStore; readonly op: "get" | "delete"; readonly key: string }
  | { readonly store: TenantKvStore; readonly op: "put" | "putIfAbsent"; readonly key: string; readonly value: string; readonly ttlMs?: number }
  | { readonly store: TenantKvStore; readonly op: "cas"; readonly key: string; readonly expected: string | null; readonly value: string; readonly ttlMs?: number }
  | { readonly store: TenantKvStore; readonly op: "list"; readonly prefix?: string; readonly limit?: number; readonly includeValues?: boolean };
export interface TenantCaps {
  kv(req: TenantKvReq): Promise<KvAns>;
  crypto(req: CryptoKeylessReq): Promise<CryptoAns>;
}
