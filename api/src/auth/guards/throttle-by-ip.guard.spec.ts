import { ThrottlerByIpGuard } from './throttle-by-ip.guard'

// This suite has two layers:
//
//   1. Unit tests over the tracker-extraction rule (fast, no DI at all).
//   2. A canActivate() integration test that drives the real
//      @nestjs/throttler machinery — an in-memory ThrottlerStorageService,
//      the real ThrottlerGuard.canActivate loop — so we exercise the same
//      code path Nest invokes per HTTP request.
//
// The bug this file guards against (CWE-345): the original implementation
// returned `req.headers['x-forwarded-for']` verbatim as the throttle key,
// so any unauthenticated client could mint a fresh throttle bucket per
// request just by rotating that header, bypassing rate limits on
// sensitive endpoints such as login and password reset.
import {
  ThrottlerStorageService,
  ThrottlerException,
  ThrottlerModuleOptions,
} from '@nestjs/throttler'
import { Reflector } from '@nestjs/core'

describe('ThrottlerByIpGuard tracker extraction (CWE-345)', () => {
  // Build a minimal guard instance. The ThrottlerGuard parent constructor
  // takes (options, storageService, reflector); nothing in these unit
  // tests calls into that state, so `{}` stubs are sufficient.
  const buildGuard = (): ThrottlerByIpGuard =>
    new ThrottlerByIpGuard({} as any, {} as any, {} as any)

  // Access the protected getTracker method via an escape hatch.
  const track = (guard: ThrottlerByIpGuard, req: any) =>
    (guard as any).getTracker(req)

  it('ignores an attacker-supplied X-Forwarded-For header when no proxy is trusted', async () => {
    const guard = buildGuard()

    // Simulate what express hands to the guard when `trust proxy` is
    // unset: req.ip is the real socket address and req.ips is empty
    // (express only fills req.ips from XFF when a proxy is trusted).
    const socketIp = '203.0.113.10'
    const req = {
      ip: socketIp,
      ips: [],
      headers: { 'x-forwarded-for': '198.51.100.1, 198.51.100.2' },
    }

    const tracker = await track(guard, req)

    // Must NOT reflect anything the attacker put in X-Forwarded-For.
    expect(tracker).not.toContain('198.51.100.1')
    expect(tracker).not.toContain('198.51.100.2')
    expect(tracker).toBe(socketIp)
  })

  it('produces the same tracker across requests that rotate X-Forwarded-For', async () => {
    // The rate-limit bypass works by getting a *different* tracker for
    // every request. Prove the tracker is stable when only XFF changes.
    const guard = buildGuard()
    const socketIp = '203.0.113.10'

    const trackers: string[] = []
    for (let i = 0; i < 5; i++) {
      const req = {
        ip: socketIp,
        ips: [],
        headers: { 'x-forwarded-for': `10.0.0.${i}` },
      }
      trackers.push(await track(guard, req))
    }

    // All requests came from the same socket, so all trackers must match
    // — otherwise every request lands in its own throttle bucket and the
    // rate limiter never fires.
    expect(new Set(trackers).size).toBe(1)
    expect(trackers[0]).toBe(socketIp)
  })

  it('uses the client IP that express derived from a trusted proxy (req.ip via trust proxy)', async () => {
    // When the operator enables `trust proxy`, express populates req.ip
    // with the real client (rightmost untrusted hop) and req.ips with the
    // full chain. The guard should honor that value.
    const guard = buildGuard()
    const req = {
      ip: '198.51.100.1', // real client, computed by express
      ips: ['198.51.100.1', '10.0.0.1'], // chain filled by express
      headers: { 'x-forwarded-for': '198.51.100.1, 10.0.0.1' },
    }

    const tracker = await track(guard, req)
    expect(tracker).toBe('198.51.100.1')
  })

  it('falls back to req.ip when the X-Forwarded-For header is missing', async () => {
    const guard = buildGuard()
    const req = {
      ip: '203.0.113.99',
      ips: [],
      headers: {},
    }

    expect(await track(guard, req)).toBe('203.0.113.99')
  })
})

describe('ThrottlerByIpGuard end-to-end (CWE-345 rate-limit bypass PoC)', () => {
  const LIMIT = 3
  const TTL_MS = 60_000

  // Build a fake ExecutionContext that returns the fake req/res, matching
  // what NestJS's HTTP adapter provides at runtime.
  const makeCtx = (req: any) => {
    const res = { header: jest.fn() }
    return {
      getHandler: () => ({ name: 'testHandler' }),
      getClass: () => ({ name: 'TestController' }),
      switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }),
    } as any
  }

  const buildGuard = async () => {
    const options: ThrottlerModuleOptions = [
      { name: 'default', ttl: TTL_MS, limit: LIMIT },
    ]
    const storage = new ThrottlerStorageService()
    const reflector = new Reflector()
    const guard = new ThrottlerByIpGuard(options, storage, reflector)
    await guard.onModuleInit()
    return { guard, storage }
  }

  // Simulate an untrusted deployment: no trust proxy, so req.ips is [] and
  // req.ip is always the real socket address. The attacker only controls
  // the X-Forwarded-For header.
  const attackerReq = (headerIp: string) => ({
    ip: '203.0.113.10',
    ips: [],
    headers: { 'x-forwarded-for': headerIp },
  })

  it('enforces the limit against the socket IP even when X-Forwarded-For is rotated', async () => {
    const { guard, storage } = await buildGuard()

    try {
      // Fire LIMIT requests, each with a different XFF value. All should
      // be allowed — normal below-the-limit path.
      for (let i = 0; i < LIMIT; i++) {
        const ctx = makeCtx(attackerReq(`10.0.0.${i}`))
        await expect(guard.canActivate(ctx)).resolves.toBe(true)
      }

      // The next request from the same socket, but again with a fresh
      // XFF, must be blocked. Before the fix this returned true forever
      // because every request landed in a new bucket keyed on the header.
      const ctx = makeCtx(attackerReq('10.0.0.999'))
      await expect(guard.canActivate(ctx)).rejects.toBeInstanceOf(
        ThrottlerException,
      )
    } finally {
      // Free the pending TTL timer created by ThrottlerStorageService so
      // Jest's --detectOpenHandles stays clean.
      storage.onApplicationShutdown()
    }
  })
})
