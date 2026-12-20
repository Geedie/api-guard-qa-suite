import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";

export function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function createSecurityHeadersMiddleware() {
  return (_req: Request, res: Response, next: NextFunction): void => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Security-Policy", "default-src 'none'");
    next();
  };
}

export interface RateLimitMiddlewareOptions {
  windowMs: number;
  maxRequests: number;
  maxKeys?: number;
  keyFn?: (req: Request) => string;
}

export function createRateLimitMiddleware(options: RateLimitMiddlewareOptions) {
  const windowMs = Math.max(1, options.windowMs);
  const maxRequests = Math.max(1, options.maxRequests);
  const maxKeys = Math.max(1, options.maxKeys ?? 1000);
  const keyFn = options.keyFn ?? ((req: Request) => req.ip || "unknown");
  const buckets = new Map<string, number[]>();

  const pruneExpired = (now: number): void => {
    for (const [key, timestamps] of buckets.entries()) {
      const fresh = timestamps.filter((ts) => now - ts < windowMs);
      if (fresh.length === 0) {
        buckets.delete(key);
      } else {
        buckets.set(key, fresh);
      }
    }
  };

  const middleware = (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const key = keyFn(req);
    const existing = (buckets.get(key) ?? []).filter((ts) => now - ts < windowMs);

    if (existing.length >= maxRequests) {
      const oldest = existing[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - oldest)) / 1000));
      res.setHeader("Retry-After", String(retryAfterSec));
      res.status(429).json({
        error: "Too many requests",
        code: "RATE_LIMIT_EXCEEDED",
      });
      return;
    }

    existing.push(now);
    if (!buckets.has(key) && buckets.size >= maxKeys) {
      pruneExpired(now);
      if (buckets.size >= maxKeys) {
        const oldestKey = buckets.keys().next().value;
        if (oldestKey !== undefined) {
          buckets.delete(oldestKey);
        }
      }
    }
    buckets.set(key, existing);
    next();
  };

  return {
    middleware,
    reset: () => {
      buckets.clear();
    },
  };
}
