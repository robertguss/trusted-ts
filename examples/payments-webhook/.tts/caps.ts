export const TTS_MANIFEST_SHA256 = "5cb460d63acad505b24dad4d393ec3b42e57c5f86eb73fa1254c5b96f04dc890";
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
export type WebhookHttpOrigin = "ledger";
export type WebhookKvStore = "idempotency";
export type WebhookKvReq =
  | { readonly store: WebhookKvStore; readonly op: "get" | "delete"; readonly key: string }
  | { readonly store: WebhookKvStore; readonly op: "put" | "putIfAbsent"; readonly key: string; readonly value: string; readonly ttlMs?: number }
  | { readonly store: WebhookKvStore; readonly op: "cas"; readonly key: string; readonly expected: string | null; readonly value: string; readonly ttlMs?: number }
  | { readonly store: WebhookKvStore; readonly op: "list"; readonly prefix?: string; readonly limit?: number; readonly includeValues?: boolean };
export interface WebhookCaps {
  http(req: { readonly origin: WebhookHttpOrigin; readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"; readonly path: string; readonly headers?: ListenHeader[]; readonly body?: string; readonly bodyBase64?: string; readonly json?: HttpJson; readonly parse?: "text" | "json" | "base64" }): Promise<HttpCapAns>;
  kv(req: WebhookKvReq): Promise<KvAns>;
  crypto(req: CryptoKeylessReq): Promise<CryptoAns>;
}
