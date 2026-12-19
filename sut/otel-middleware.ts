import { context, SpanStatusCode, trace } from "@opentelemetry/api";
import { resourceFromAttributes } from "@opentelemetry/resources";
import {
  BasicTracerProvider,
  InMemorySpanExporter,
  SimpleSpanProcessor,
} from "@opentelemetry/sdk-trace-node";
import { ATTR_SERVICE_NAME } from "@opentelemetry/semantic-conventions";
import type { NextFunction, Request, Response } from "express";

export const spanExporter = new InMemorySpanExporter();

const provider = new BasicTracerProvider({
  resource: resourceFromAttributes({
    [ATTR_SERVICE_NAME]: "api-guard-multi-tenant-sut",
  }),
  spanProcessors: [new SimpleSpanProcessor(spanExporter)],
});

const tracer = provider.getTracer("api-guard-sut-tracer");

export function otelTraceMiddleware(req: Request, res: Response, next: NextFunction): void {
  const incomingTraceparent = req.header("traceparent");
  let traceId: string | undefined;
  if (incomingTraceparent) {
    const parts = incomingTraceparent.split("-");
    if (parts.length === 4 && /^[0-9a-f]{32}$/i.test(parts[1])) {
      traceId = parts[1].toLowerCase();
    }
  }

  const span = tracer.startSpan(`${req.method} ${req.path}`);
  const effectiveTraceId = traceId ?? span.spanContext().traceId;
  const spanId = span.spanContext().spanId;
  const responseTraceparent = `00-${effectiveTraceId}-${spanId}-01`;

  res.setHeader("x-trace-id", effectiveTraceId);
  res.setHeader("traceparent", responseTraceparent);

  res.on("finish", () => {
    span.setAttribute("http.method", req.method);
    span.setAttribute("http.route", req.path);
    span.setAttribute("http.status_code", res.statusCode);
    if (res.statusCode >= 500) {
      span.setStatus({ code: SpanStatusCode.ERROR });
    }
    span.end();
  });

  context.with(trace.setSpan(context.active(), span), () => next());
}
