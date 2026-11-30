import { z } from "zod"
import { ACCESS_CHANGED_EVENT, ACCOUNT_MERGED_EVENT, EVENT_LIFETIME_SEC } from "./constants"

/** Claims of an access-changed Security Event Token (RFC 8417). Carries no data beyond "pull now". */
export type AccessChangedEventClaims = {
  iss: string
  aud: string
  jti: string
  iat: number
  exp: number
  events: { [ACCESS_CHANGED_EVENT]: { projection: string } }
}

/**
 * Builds the claims the IdP signs for each delivery attempt (header `typ: secevent+jwt`).
 * `jti` may repeat across retries; receivers never deduplicate on it.
 */
export function accessChangedEventClaims(input: {
  issuer: string
  audience: string
  jti: string
  projection: string
  /** Epoch seconds; defaults to now. */
  now?: number
}): AccessChangedEventClaims {
  const iat = input.now ?? Math.floor(Date.now() / 1000)
  return {
    iss: input.issuer,
    aud: input.audience,
    jti: input.jti,
    iat,
    exp: iat + EVENT_LIFETIME_SEC,
    events: { [ACCESS_CHANGED_EVENT]: { projection: input.projection } },
  }
}

/** Consumer schema for the verified claims; signature, issuer and audience are checked by `jose`. */
export const accessChangedEventSchema = z.object({
  jti: z.string().min(1),
  iat: z.number().int(),
  exp: z.number().int(),
  events: z.object({
    [ACCESS_CHANGED_EVENT]: z.object({ projection: z.string().min(1) }),
  }),
})

/**
 * Claims of an account-merged Security Event Token: IdP user `from` became part of user `into`
 * and no longer exists; its subject is now an alias of `into`. Unlike access-changed, each merge
 * has its own `jti`, reused only by retries of that merge.
 */
export type AccountMergedEventClaims = {
  iss: string
  aud: string
  jti: string
  iat: number
  exp: number
  events: { [ACCOUNT_MERGED_EVENT]: { from: string; into: string } }
}

/** Builds the claims the IdP signs for each delivery attempt of one merge (header `typ: secevent+jwt`). */
export function accountMergedEventClaims(input: {
  issuer: string
  audience: string
  jti: string
  /** The subject that was merged away. */
  from: string
  /** The subject it was merged into. */
  into: string
  /** Epoch seconds; defaults to now. */
  now?: number
}): AccountMergedEventClaims {
  const iat = input.now ?? Math.floor(Date.now() / 1000)
  return {
    iss: input.issuer,
    aud: input.audience,
    jti: input.jti,
    iat,
    exp: iat + EVENT_LIFETIME_SEC,
    events: { [ACCOUNT_MERGED_EVENT]: { from: input.from, into: input.into } },
  }
}

/** Consumer schema for verified account-merged claims; a user is never merged into itself. */
export const accountMergedEventSchema = z.object({
  jti: z.string().min(1),
  iat: z.number().int(),
  exp: z.number().int(),
  events: z.object({
    [ACCOUNT_MERGED_EVENT]: z
      .object({ from: z.string().min(1), into: z.string().min(1) })
      .refine((merge) => merge.from !== merge.into, "A user can't be merged into itself"),
  }),
})
