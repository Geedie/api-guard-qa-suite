import { context, SpanStatusCode, TraceFlags, trace, type SpanContext } from "@opentelemetry/api";
import { resourceFromAttributes } from "@opentelemetry/resources";
import {
  BasicTracerProvider,
  InMemorySpanExporter,
  SimpleSpanProcessor,
  type ReadableSpan,
} from "@opentelemetry/sdk-trace-node";
import { ATTR_SERVICE_NAME } from "@opentelemetry/semantic-conventions";
import type { NextFunction, Request, Response } from "express";

const DEFAULT_MAX_INMEMORY_SPANS = Number(process.env.OTEL_MAX_INMEMORY_SPANS ?? 1000);

export class BoundedInMemorySpanExporter extends InMemorySpanExporter {
  private readonly maxSpans: number;
  private readonly buffer: ReadableSpan[] = [];

  constructor(maxSpans = DEFAULT_MAX_INMEMORY_SPANS) {
    super();
    this.maxSpans = Math.max(1, maxSpans);
  }

  override export(
    spans: ReadableSpan[],
    resultCallback: (result: { code: number }) => void
  ): void {
    this.buffer.push(...spans);
    if (this.buffer.length > this.maxSpans) {
      this.buffer.splice(0, this.buffer.length - this.maxSpans);
    }
    resultCallback({ code: 0 });
  }

  override getFinishedSpans(): ReadableSpan[] {
    return this.buffer.slice();
  }

  override reset(): void {
    this.buffer.length = 0;
  }
}

export function createOtelMiddleware(maxSpans = DEFAULT_MAX_INMEMORY_SPANS): {
  spanExporter: BoundedInMemorySpanExporter;
  otelTraceMiddleware: (req: Request, res: Response, next: NextFunction) => void;
} {
  const localExporter = new BoundedInMemorySpanExporter(maxSpans);
  const provider = new BasicTracerProvider({
    resource: resourceFromAttributes({
      [ATTR_SERVICE_NAME]: "api-guard-multi-tenant-sut",
    }),
    spanProcessors: [new SimpleSpanProcessor(localExporter)],
  });
  const tracer = provider.getTracer("api-guard-sut-tracer");

  const middleware = (req: Request, res: Response, next: NextFunction): void => {
    const incomingTraceparent = req.header("traceparent");
    let parentContext = context.active();
    if (incomingTraceparent) {
      const parts = incomingTraceparent.trim().split("-");
      if (
        parts.length === 4 &&
        /^[0-9a-f]{2}$/i.test(parts[0]) &&
        parts[0].toLowerCase() !== "ff" &&
        /^[0-9a-f]{32}$/i.test(parts[1]) &&
        !/^0{32}$/.test(parts[1]) &&
        /^[0-9a-f]{16}$/i.test(parts[2]) &&
        !/^0{16}$/.test(parts[2]) &&
        /^[0-9a-f]{2}$/i.test(parts[3])
      ) {
        const parsedFlags = parseInt(parts[3], 16);
        const remoteSpanContext: SpanContext = {
          traceId: parts[1].toLowerCase(),
          spanId: parts[2].toLowerCase(),
          traceFlags: (parsedFlags & 0x01) === 1 ? TraceFlags.SAMPLED : TraceFlags.NONE,
          isRemote: true,
        };
        parentContext = trace.setSpanContext(parentContext, remoteSpanContext);
      }
    }

    const span = tracer.startSpan(`${req.method} ${req.path}`, undefined, parentContext);
    const spanCtx = span.spanContext();
    const effectiveTraceId = spanCtx.traceId;
    const spanId = spanCtx.spanId;
    const flagHex = (spanCtx.traceFlags & 0xff).toString(16).padStart(2, "0");
    const responseTraceparent = `00-${effectiveTraceId}-${spanId}-${flagHex}`;

    res.setHeader("x-trace-id", effectiveTraceId);
    res.setHeader("traceparent", responseTraceparent);

    let ended = false;
    const endSpan = (aborted: boolean) => {
      if (ended) return;
      ended = true;
      const routePath =
        req.route && typeof req.route.path === "string" ? req.route.path : req.path;
      span.setAttribute("http.request.method", req.method);
      span.setAttribute("http.route", routePath);
      span.setAttribute("http.response.status_code", res.statusCode);
      if (aborted || res.statusCode >= 500) {
        span.setStatus({ code: SpanStatusCode.ERROR });
      }
      span.end();
    };

    res.on("finish", () => endSpan(false));
    res.on("close", () => endSpan(!res.writableEnded));

    context.with(trace.setSpan(parentContext, span), () => next());
  };

  return { spanExporter: localExporter, otelTraceMiddleware: middleware };
}

const defaultOtel = createOtelMiddleware();
export const spanExporter = defaultOtel.spanExporter;
export const otelTraceMiddleware = defaultOtel.otelTraceMiddleware;
