import { describe, expect, it } from "vitest"
import {
  ACCESS_CHANGED_EVENT,
  ACCOUNT_MERGED_EVENT,
  type AccountMerge,
  accessChangedEventClaims,
  accountMergedEventClaims,
  createAccessEventHandler,
  createKeyStore,
} from "../src"
import { BACKEND, fakeFetch, ISSUER, JWKS_URL, sign, signingKey } from "./idp"

const key = await signingKey("k1")
const store = createKeyStore({
  jwksUrl: JWKS_URL,
  fetch: fakeFetch(() => Response.json({ keys: [key.publicJwk] })).fetch,
})
await store.start()
store.stop()

function handler(refresh: () => Promise<void>, pullTimeoutMs = 200) {
  let pulls = 0
  const handle = createAccessEventHandler({
    keyStore: store,
    issuer: ISSUER,
    audience: BACKEND,
    projection: "backend",
    snapshot: {
      refresh: () => {
        pulls++
        return refresh()
      },
    },
    pullTimeoutMs,
    onError: () => {},
  })
  return { handle, pulls: () => pulls }
}

const event = (overrides: Record<string, unknown> = {}, typ = "secevent+jwt") =>
  sign(
    key,
    {
      ...accessChangedEventClaims({ issuer: ISSUER, audience: BACKEND, jti: "access-1", projection: "backend" }),
      ...overrides,
    },
    { typ }
  )

const post = (body: string, contentType = "application/secevent+jwt") =>
  new Request("http://backend/internal/events", { method: "POST", headers: { "Content-Type": contentType }, body })

describe("createAccessEventHandler", () => {
  it("pulls and answers 202 for a valid event, every time it arrives", async () => {
    const { handle, pulls } = handler(async () => {})
    const token = await event()
    expect((await handle(post(token))).status).toBe(202)
    expect((await handle(post(token))).status).toBe(202)
    expect(pulls()).toBe(2)
  })

  it.each([
    ["an access token", {}, "at+jwt"],
    ["another audience", { aud: "https://auth.example.org/api/internal" }, undefined],
    ["another issuer", { iss: "https://evil.example/api/auth" }, undefined],
    ["an expired event", { iat: 1, exp: 61 }, undefined],
  ])("rejects %s with 401 without pulling", async (_name, overrides, typ) => {
    const { handle, pulls } = handler(async () => {})
    expect((await handle(post(await event(overrides, typ)))).status).toBe(401)
    expect(pulls()).toBe(0)
  })

  it("rejects another projection and other event types", async () => {
    const { handle, pulls } = handler(async () => {})
    const other = await event({ events: { [ACCESS_CHANGED_EVENT]: { projection: "rooms" } } })
    expect((await handle(post(other))).status).toBe(400)
    const unknown = await event({ events: { "https://example.org/other": {} } })
    expect((await handle(post(unknown))).status).toBe(400)
    expect(pulls()).toBe(0)
  })

  it("rejects other methods and content types", async () => {
    const { handle } = handler(async () => {})
    expect((await handle(new Request("http://backend/internal/events"))).status).toBe(405)
    expect((await handle(post(await event(), "application/json"))).status).toBe(415)
  })

  it("refuses oversized bodies without pulling, even without a Content-Length", async () => {
    const { handle, pulls } = handler(async () => {})
    const chunk = new TextEncoder().encode("a".repeat(8_192))
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(chunk)
      },
    })
    const request = new Request("http://backend/internal/events", {
      method: "POST",
      headers: { "Content-Type": "application/secevent+jwt" },
      body: stream,
      duplex: "half",
    } as RequestInit)
    expect((await handle(request)).status).toBe(413)
    expect(pulls()).toBe(0)
  })

  it("answers 503 when the pull fails or outlasts the budget", async () => {
    const failing = handler(async () => {
      throw new Error("IdP down")
    })
    expect((await failing.handle(post(await event()))).status).toBe(503)
    const slow = handler(() => new Promise((resolve) => setTimeout(resolve, 1_000)), 20)
    expect((await slow.handle(post(await event()))).status).toBe(503)
  })
})

describe("createAccessEventHandler with account merges", () => {
  function merging(apply: (merge: AccountMerge) => Promise<void>, mergeTimeoutMs = 200) {
    const merges: AccountMerge[] = []
    let pulls = 0
    const handle = createAccessEventHandler({
      keyStore: store,
      issuer: ISSUER,
      audience: BACKEND,
      projection: "backend",
      snapshot: {
        refresh: async () => {
          pulls++
        },
      },
      onAccountMerged: (merge) => {
        merges.push(merge)
        return apply(merge)
      },
      mergeTimeoutMs,
      onError: () => {},
    })
    return { handle, merges, pulls: () => pulls }
  }

  const merged = (overrides: Record<string, unknown> = {}) =>
    sign(
      key,
      {
        ...accountMergedEventClaims({
          issuer: ISSUER,
          audience: BACKEND,
          jti: "account-merged-1",
          from: "usr_b",
          into: "usr_a",
        }),
        ...overrides,
      },
      { typ: "secevent+jwt" }
    )

  it("applies the merge and answers 202, without pulling", async () => {
    const { handle, merges, pulls } = merging(async () => {})
    expect((await handle(post(await merged()))).status).toBe(202)
    expect(merges).toEqual([{ jti: "account-merged-1", from: "usr_b", into: "usr_a" }])
    expect(pulls()).toBe(0)
  })

  it("passes a retry on with the same jti, for the receiver to recognise", async () => {
    const { handle, merges } = merging(async () => {})
    const token = await merged()
    await handle(post(token))
    await handle(post(token))
    expect(merges.map((merge) => merge.jti)).toEqual(["account-merged-1", "account-merged-1"])
  })

  it("still pulls for access-changed events", async () => {
    const { handle, merges, pulls } = merging(async () => {})
    expect((await handle(post(await event()))).status).toBe(202)
    expect(pulls()).toBe(1)
    expect(merges).toEqual([])
  })

  it("answers 503 when the merge fails, throws or outlasts the budget, so the IdP retries", async () => {
    const failing = merging(async () => {
      throw new Error("database down")
    })
    expect((await failing.handle(post(await merged()))).status).toBe(503)
    const throwing = merging(() => {
      throw new Error("thrown before any promise")
    })
    expect((await throwing.handle(post(await merged()))).status).toBe(503)
    const slow = merging(() => new Promise((resolve) => setTimeout(resolve, 1_000)), 20)
    expect((await slow.handle(post(await merged()))).status).toBe(503)
  })

  it.each([
    ["no from", { into: "usr_a" }],
    ["an empty into", { from: "usr_b", into: "" }],
    ["a user merged into itself", { from: "usr_a", into: "usr_a" }],
  ])("rejects a merge with %s with 400, without applying it", async (_name, payload) => {
    const { handle, merges } = merging(async () => {})
    const token = await merged({ events: { [ACCOUNT_MERGED_EVENT]: payload } })
    expect((await handle(post(token))).status).toBe(400)
    expect(merges).toEqual([])
  })

  it("rejects a forged merge with 401", async () => {
    const { handle, merges } = merging(async () => {})
    const forged = await signingKey("k1")
    const token = await sign(
      forged,
      accountMergedEventClaims({ issuer: ISSUER, audience: BACKEND, jti: "x", from: "usr_b", into: "usr_a" }),
      { typ: "secevent+jwt" }
    )
    expect((await handle(post(token))).status).toBe(401)
    expect(merges).toEqual([])
  })

  it("refuses merges with 400 when the service doesn't handle them", async () => {
    const { handle, pulls } = handler(async () => {})
    expect((await handle(post(await merged()))).status).toBe(400)
    expect(pulls()).toBe(0)
  })
})
