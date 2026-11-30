import { type JWTPayload, jwtVerify } from "jose"
import {
  ACCESS_CHANGED_EVENT,
  ACCOUNT_MERGED_EVENT,
  EVENT_CONTENT_TYPE,
  SIGNING_ALGORITHMS,
  TOKEN_TYPES,
} from "../contract/constants"
import { accessChangedEventSchema, accountMergedEventSchema } from "../contract/event"
import { AuthKitError } from "../errors"
import type { KeyStore } from "../key-store"
import type { AccessSnapshotClient } from "./client"

/** Stays below the IdP's 8 s delivery timeout (`IDP_EVENT_TIMEOUT_MS`). */
export const DEFAULT_EVENT_PULL_TIMEOUT_MS = 6_000
/** Stays below the IdP's 8 s delivery timeout, like the pull. */
export const DEFAULT_MERGE_TIMEOUT_MS = 6_000
/** An event is a signed "pull now" or merge notice of a few hundred bytes. */
const MAX_EVENT_BYTES = 16_384

export interface AccessEventHandlerOptions {
  keyStore: Pick<KeyStore, "getKey">
  issuer: string
  /** This service's resource identifier; the event's `aud`. */
  audience: string
  projection: string
  snapshot: Pick<AccessSnapshotClient, "refresh">
  /** How long to wait for the triggered pull before answering `503`. */
  pullTimeoutMs?: number
  clockToleranceSec?: number
  /**
   * Applies an account merge: IdP user `from` no longer exists and its subject is now an alias
   * of `into`. Repoint what the service keys on `from`, then resolve. A rejection answers `503`
   * and the IdP retries the same event. Without this option, account-merged events are refused
   * with `400`, and the IdP keeps retrying them.
   *
   * Make it idempotent by `jti`: a retry carries the same `jti`, and may arrive while an earlier
   * attempt is still running past `mergeTimeoutMs`. The IdP sends merges one at a time, in the
   * order they happened, and only after the previous one was accepted.
   */
  onAccountMerged?: (merge: AccountMerge) => Promise<void>
  /** How long to wait for `onAccountMerged` before answering `503`. */
  mergeTimeoutMs?: number
  /** Reports rejected events, failed pulls and failed merges. */
  onError?: (error: unknown) => void
}

/** One account merge, from a verified account-merged event. */
export interface AccountMerge {
  /** The event's ID: the same for every retry of this merge, and unique to it. */
  jti: string
  /** The subject that was merged away. */
  from: string
  /** The subject it was merged into, live when the merge happened. */
  into: string
}

/** The body as text, or null once it exceeds `limit` bytes; stops reading at the limit. */
async function readAtMost(request: Request, limit: number): Promise<string | null> {
  if (Number(request.headers.get("content-length") ?? "0") > limit) return null
  if (!request.body) return ""
  const reader = request.body.getReader()
  const decoder = new TextDecoder()
  let text = ""
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) return text + decoder.decode()
    size += value.byteLength
    if (size > limit) {
      await reader.cancel()
      return null
    }
    text += decoder.decode(value, { stream: true })
  }
}

function reply(status: number, err?: string, description?: string): Response {
  if (!err) return new Response(null, { status })
  // RFC 8935 §2.3 error body.
  return Response.json({ err, description }, { status })
}

/** `202` once `work` succeeds, `503` if it fails or outlasts `timeoutMs` (it keeps running). */
async function within(work: Promise<unknown>, timeoutMs: number, onError?: (error: unknown) => void) {
  let timeout: ReturnType<typeof setTimeout> | undefined
  const done = work.then(
    () => true,
    (error) => {
      onError?.(error)
      return false
    }
  )
  const timedOut = new Promise<false>((resolve) => {
    timeout = setTimeout(() => resolve(false), timeoutMs)
  })
  try {
    return (await Promise.race([done, timedOut])) ? reply(202) : reply(503)
  } finally {
    clearTimeout(timeout)
  }
}

/**
 * Receiver for the IdP's events on one endpoint (RFC §5.6), as a Fetch API handler that Hono,
 * Bun and Node frameworks can mount. Verifies the SET (`typ: secevent+jwt`, issuer, audience),
 * then, by event URI:
 *
 * - **access-changed** (for this `projection`): pulls the snapshot. Never deduplicates by `jti`:
 *   the IdP reuses it on retries that may cover newer changes.
 * - **account-merged:** calls `onAccountMerged`; refused with `400` when it isn't set.
 *
 * Answers `202` once the pull or merge completes, `503` if it fails or exceeds its timeout (it
 * keeps running), `401` for an invalid token, `400` for any other event.
 */
export function createAccessEventHandler(options: AccessEventHandlerOptions): (request: Request) => Promise<Response> {
  const pullTimeoutMs = options.pullTimeoutMs ?? DEFAULT_EVENT_PULL_TIMEOUT_MS
  const mergeTimeoutMs = options.mergeTimeoutMs ?? DEFAULT_MERGE_TIMEOUT_MS

  return async (request) => {
    if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } })
    const contentType = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase()
    if (contentType !== EVENT_CONTENT_TYPE) return reply(415, "invalid_request", "Expected a security event token")
    const raw = await readAtMost(request, MAX_EVENT_BYTES)
    if (raw === null) return reply(413, "invalid_request", "Event too large")
    const body = raw.trim()
    if (body.length === 0) return reply(400, "invalid_request", "Invalid body")

    let claims: JWTPayload
    try {
      ;({ payload: claims } = await jwtVerify(body, options.keyStore.getKey, {
        issuer: options.issuer,
        audience: options.audience,
        typ: TOKEN_TYPES.event,
        algorithms: [...SIGNING_ALGORITHMS],
        requiredClaims: ["iat", "exp", "jti"],
        clockTolerance: options.clockToleranceSec ?? 30,
      }))
    } catch (error) {
      options.onError?.(error)
      // Without keys the event may be valid: let the IdP retry instead of dropping it.
      if (error instanceof AuthKitError && error.code === "keys_unavailable") return reply(503)
      return reply(401, "authentication_failed", "Invalid security event token")
    }
    const events = claims.events
    if (typeof events === "object" && events !== null && ACCOUNT_MERGED_EVENT in events) {
      const { onAccountMerged } = options
      const merge = accountMergedEventSchema.safeParse(claims)
      if (!onAccountMerged || !merge.success) return reply(400, "invalid_request", "Unexpected event")
      const { from, into } = merge.data.events[ACCOUNT_MERGED_EVENT]
      // A synchronous throw counts as a failed merge too, so it answers 503 rather than escaping.
      const applied = Promise.resolve().then(() => onAccountMerged({ jti: merge.data.jti, from, into }))
      return within(applied, mergeTimeoutMs, options.onError)
    }

    const event = accessChangedEventSchema.safeParse(claims)
    if (!event.success || event.data.events[ACCESS_CHANGED_EVENT].projection !== options.projection)
      return reply(400, "invalid_request", "Unexpected event")
    return within(options.snapshot.refresh(), pullTimeoutMs, options.onError)
  }
}
