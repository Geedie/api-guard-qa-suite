import crypto from "node:crypto";
import type { TestInfo } from "@playwright/test";

export function createTraceparentHeader(): { traceId: string; traceparent: string } {
  const traceId = crypto.randomBytes(16).toString("hex");
  const spanId = crypto.randomBytes(8).toString("hex");
  return {
    traceId,
    traceparent: `00-${traceId}-${spanId}-01`,
  };
}

export async function attachTraceMetadata(
  testInfo: TestInfo,
  traceId: string,
  endpoint: string
): Promise<void> {
  await testInfo.attach("otel-trace-correlation", {
    body: JSON.stringify({ traceId, endpoint, timestamp: new Date().toISOString() }, null, 2),
    contentType: "application/json",
  });
}
