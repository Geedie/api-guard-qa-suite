import type { APIRequestContext, APIResponse } from "@playwright/test";

export interface ApiClientIdentity {
  token: string;
  tenantId: string;
  role: "ADMIN" | "USER";
}

export class ApiGuardClient {
  constructor(
    private readonly request: APIRequestContext,
    public readonly identity?: ApiClientIdentity
  ) {}

  private authHeaders(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = {};
    if (this.identity?.token) {
      headers.Authorization = `Bearer ${this.identity.token}`;
    }
    if (extra) {
      Object.assign(headers, extra);
    }
    return headers;
  }

  reset(): Promise<APIResponse> {
    return this.request.post("/test/reset");
  }

  health(): Promise<APIResponse> {
    return this.request.get("/health");
  }

  readyz(): Promise<APIResponse> {
    return this.request.get("/readyz");
  }

  createWorkspace(name: string, headers?: Record<string, string>): Promise<APIResponse> {
    return this.request.post("/api/v1/workspaces", {
      headers: this.authHeaders(headers),
      data: { name },
    });
  }

  listWorkspaces(headers?: Record<string, string>): Promise<APIResponse> {
    return this.request.get("/api/v1/workspaces", {
      headers: this.authHeaders(headers),
    });
  }

  createOrder(
    payload: { workspaceId: string; item: string; quantity: number },
    headers?: Record<string, string>
  ): Promise<APIResponse> {
    return this.request.post("/api/v1/orders", {
      headers: this.authHeaders(headers),
      data: payload,
    });
  }

  getOrder(orderId: string, headers?: Record<string, string>): Promise<APIResponse> {
    return this.request.get(`/api/v1/orders/${orderId}`, {
      headers: this.authHeaders(headers),
    });
  }

  cancelOrder(
    orderId: string,
    status: string = "CANCELLED",
    headers?: Record<string, string>
  ): Promise<APIResponse> {
    return this.request.patch(`/api/v1/orders/${orderId}`, {
      headers: this.authHeaders(headers),
      data: { status },
    });
  }

  getProfile(headers?: Record<string, string>): Promise<APIResponse> {
    return this.request.get("/api/v1/users/me", {
      headers: this.authHeaders(headers),
    });
  }

  patchProfile(payload: Record<string, unknown>, headers?: Record<string, string>): Promise<APIResponse> {
    return this.request.patch("/api/v1/users/me", {
      headers: this.authHeaders(headers),
      data: payload,
    });
  }

  deleteAdminUser(userId: string, headers?: Record<string, string>): Promise<APIResponse> {
    return this.request.delete(`/api/v1/admin/users/${userId}`, {
      headers: this.authHeaders(headers),
    });
  }

  exportAudit(headers?: Record<string, string>): Promise<APIResponse> {
    return this.request.post("/api/v1/admin/audit-export", {
      headers: this.authHeaders(headers),
    });
  }

  getTraces(traceId?: string): Promise<APIResponse> {
    const query = traceId ? `?traceId=${encodeURIComponent(traceId)}` : "";
    return this.request.get(`/test/traces${query}`);
  }
}
