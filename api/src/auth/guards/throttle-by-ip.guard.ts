import { Injectable } from '@nestjs/common'
import { ThrottlerGuard } from '@nestjs/throttler'

/**
 * Rate-limits requests by the client's IP address.
 *
 * The tracker is derived from `req.ip` (and, when available, `req.ips[0]`),
 * both of which are computed by Express from the socket address and — only
 * when the operator has explicitly configured `trust proxy` — the
 * `X-Forwarded-For` header. We deliberately do NOT read the raw
 * `X-Forwarded-For` header here: doing so let unauthenticated clients mint
 * a fresh throttle bucket per request just by rotating that header,
 * bypassing rate limits on sensitive endpoints such as login and password
 * reset (CWE-345).
 *
 * If the app is deployed behind a reverse proxy, enable trust proxy in
 * bootstrap (e.g. `app.set('trust proxy', <numHops or list>)`) so Express
 * populates `req.ip` with the real client address.
 */
@Injectable()
export class ThrottlerByIpGuard extends ThrottlerGuard {
  protected async getTracker(req: Record<string, any>): Promise<string> {
    return this.extractIP(req)
  }

  private extractIP(req: Record<string, any>): string {
    // `req.ips` is only populated by Express when `trust proxy` is enabled;
    // its first element is the outermost (client-side) address in the chain.
    if (Array.isArray(req.ips) && req.ips.length) {
      return req.ips[0]
    }
    return req.ip
  }
}
