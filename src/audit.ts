export interface ProxyAuditEvent {
  timestamp?: string;
  url: string;
  method: string;
  domain: string;
  allowed: boolean;
  status?: number;
  durationMs: number;
  service?: string;
  reason: string;
}

export interface AuditSink {
  emit(event: ProxyAuditEvent): Promise<void>;
}

export interface JsonStdoutSinkOptions {
  stream?: Pick<NodeJS.WritableStream, "write">;
}

export interface WebhookSinkOptions {
  url: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

export interface OtelSinkOptions {
  endpoint: string;
  headers?: Record<string, string>;
  serviceName?: string;
  timeoutMs?: number;
}

const DEFAULT_TIMEOUT_MS = 5000;

function withTimestamp(event: ProxyAuditEvent): ProxyAuditEvent & { timestamp: string } {
  return {
    ...event,
    timestamp: event.timestamp ?? new Date().toISOString(),
  };
}

/**
 * Emit structured single-line JSON audit events (NDJSON) to stdout or a custom writable stream.
 */
export function createJsonStdoutSink(options: JsonStdoutSinkOptions = {}): AuditSink {
  const stream = options.stream ?? process.stdout;
  return {
    async emit(event: ProxyAuditEvent): Promise<void> {
      try {
        stream.write(`${JSON.stringify(withTimestamp(event))}\n`);
      } catch {
        // Audit failures must never crash the proxy.
      }
    },
  };
}

/**
 * Emit audit events as JSON POST payloads to a generic HTTP webhook endpoint.
 */
export function createWebhookSink(options: WebhookSinkOptions): AuditSink {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  return {
    async emit(event: ProxyAuditEvent): Promise<void> {
      const payload = withTimestamp(event);
      try {
        const res = await fetch(options.url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...options.headers,
          },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (!res.ok) {
          console.error(`[audit] webhook sink returned HTTP ${res.status} for ${event.domain}`);
        }
      } catch {
        console.error(`[audit] webhook sink failed for ${event.method} ${event.domain}`);
      }
    },
  };
}

/**
 * Emit audit events as OTLP/HTTP JSON log records to an OpenTelemetry collector endpoint.
 */
export function createOtelSink(options: OtelSinkOptions): AuditSink {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const serviceName = options.serviceName ?? "agent-egress-proxy";

  return {
    async emit(event: ProxyAuditEvent): Promise<void> {
      const stamped = withTimestamp(event);
      const timeUnixNano = `${BigInt(Date.parse(stamped.timestamp)) * 1_000_000n}`;

      const attributes: Array<{
        key: string;
        value: { stringValue?: string; boolValue?: boolean; intValue?: string };
      }> = [
        { key: "egress.method", value: { stringValue: stamped.method } },
        { key: "egress.url", value: { stringValue: stamped.url } },
        { key: "egress.domain", value: { stringValue: stamped.domain } },
        { key: "egress.allowed", value: { boolValue: stamped.allowed } },
        { key: "egress.duration_ms", value: { intValue: String(Math.round(stamped.durationMs)) } },
        { key: "egress.reason", value: { stringValue: stamped.reason } },
      ];

      if (stamped.status !== undefined) {
        attributes.push({ key: "http.response.status_code", value: { intValue: String(stamped.status) } });
      }
      if (stamped.service !== undefined) {
        attributes.push({ key: "egress.credential_service", value: { stringValue: stamped.service } });
      }

      const otlpPayload = {
        resourceLogs: [
          {
            resource: {
              attributes: [{ key: "service.name", value: { stringValue: serviceName } }],
            },
            scopeLogs: [
              {
                scope: { name: "agent-egress-proxy" },
                logRecords: [
                  {
                    timeUnixNano,
                    severityNumber: stamped.allowed ? 9 : 13,
                    severityText: stamped.allowed ? "INFO" : "WARN",
                    body: {
                      stringValue: `${stamped.allowed ? "ALLOW" : "DENY"} ${stamped.method} ${stamped.domain}`,
                    },
                    attributes,
                  },
                ],
              },
            ],
          },
        ],
      };

      try {
        const res = await fetch(options.endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...options.headers,
          },
          body: JSON.stringify(otlpPayload),
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (!res.ok) {
          console.error(`[audit] otel sink returned HTTP ${res.status} for ${event.domain}`);
        }
      } catch {
        console.error(`[audit] otel sink failed for ${event.method} ${event.domain}`);
      }
    },
  };
}

/**
 * Fan out audit events to multiple sinks. Individual sink failures are isolated.
 */
export function createMultiSink(sinks: AuditSink[]): AuditSink {
  return {
    async emit(event: ProxyAuditEvent): Promise<void> {
      await Promise.allSettled(sinks.map((sink) => sink.emit(event)));
    },
  };
}
