export const TTS_MANIFEST_SHA256 = "66396ecf57d4d8039ca9017473c091354c740d809390a9efb1c6bbbf5eefc44f";
export type ListenHeader = [string, string];
export interface ListenInText { readonly from: "listen"; readonly listener: string; readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"; readonly path: string; readonly headers: ListenHeader[]; readonly body: string; }
export interface HttpTextOut { readonly status: number; readonly headers: ListenHeader[]; readonly body: string; }
export type KvAns = { readonly ok: { readonly value?: string | null; readonly existed?: boolean; readonly keys?: string[] } } | { readonly error: string };
export type CryptoAns = { readonly ok: { readonly hex?: string; readonly base64?: string; readonly valid?: boolean } } | { readonly error: string };
export type HttpCapAns = { readonly ok: HttpTextOut } | { readonly error: string };
export type TimerAns = { readonly ok: true } | { readonly error: string };
export type BoxTextAns = { readonly ok: string } | { readonly error: string; readonly code?: string; readonly text?: string };
export type PeerTextAns = { readonly ok: string } | { readonly error: string };
export type WebhookHttpOrigin = "ledger";
export interface WebhookCaps {
  http(req: { readonly origin: WebhookHttpOrigin; readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"; readonly path: string; readonly headers?: ListenHeader[]; readonly body?: string; readonly parse?: "text" }): Promise<HttpCapAns>;
}
