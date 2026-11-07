import { TypeSafeClient, TypeSafeError, type RequestOptions } from "@typesafe-ai/sdk";
import { JevEvaluationError } from "./errors.js";
import type { JevRequest } from "./types.js";

export interface JevTransport {
  send(request: JevRequest): Promise<unknown>;
}

/** SDK-specific code is isolated here; callers only see the narrow transport contract. */
export class TypeSafeTransport implements JevTransport {
  private readonly client: TypeSafeClient;
  private readonly options: RequestOptions;

  constructor(config: { apiKey?: string; baseURL?: string; timeoutMs?: number; model?: string } = {}) {
    const apiKey = config.apiKey?.trim() || process.env.TYPESAFE_API_KEY?.trim();
    if (!apiKey) throw new JevEvaluationError("configuration", "TYPESAFE_API_KEY is required for the Jev transport.");
    try {
      this.client = new TypeSafeClient({
        apiKey,
        baseURL: config.baseURL,
        defaultModel: config.model,
        timeout: config.timeoutMs ?? 10_000,
        logLevel: "off",
        retry: { maxRetries: 0 },
      });
    } catch (error) {
      if (error instanceof TypeSafeError) throw new JevEvaluationError("configuration", "Jev SDK configuration is invalid.");
      throw error;
    }
    this.options = { timeout: config.timeoutMs ?? 10_000, retry: { maxRetries: 0 } };
  }

  async send(request: JevRequest): Promise<unknown> {
    return await this.client.systemOne(request, this.options);
  }
}
