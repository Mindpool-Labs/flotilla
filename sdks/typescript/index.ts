/** Initialize the wasm-bindgen module before passing it as wasm. */
export interface PrivateBindings {
  verify_provider_attestation_json(input: string): string;
  seal_request_v3_json(input: string): string;
  open_chunk_v3_json(input: string): string;
}
type Options = { apiKey: string } & (
  | { proxyURL: string }
  | { baseURL: string; wasm: PrivateBindings; policy: object;
      requirePostQuantum?: boolean; paddingProfile?: "standard" | "strict" }
);
export type ChatRequest = {
  model: string;
  messages: Array<{ role: string; content: string }>;
  stream?: boolean;
  [parameter: string]: unknown;
};
export type Chunk = {
  object: "chat.completion.chunk";
  model: string;
  choices: Array<{ index: number; delta: { content: string }; finish_reason: string | null }>;
};
export type Completion = {
  object: "chat.completion";
  model: string;
  choices: Array<{ index: number; message: { role: string; content: string }; finish_reason: string | null }>;
};

async function readListing(response: Response) {
  if (!response.body) throw new Error("missing listing");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0, text = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) return JSON.parse(text + decoder.decode());
      size += value.byteLength;
      if (size > 64 * 1024 * 1024) throw new Error("oversized discovery response");
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    await reader.cancel();
  }
}

async function* events(response: Response): AsyncGenerator<string> {
  if (!response.body) throw new Error("TruncatedStream");
  const reader = response.body.getReader();
  const buffer = new Uint8Array(131072);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let length = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      for (const byte of value) {
        if (byte === 10) {
          const line = decoder.decode(buffer.subarray(0, length));
          length = 0;
          if (line.startsWith("data:")) yield line.slice(5).trim();
        } else {
          if (length === buffer.length) throw new Error("oversized event");
          buffer[length++] = byte;
        }
      }
    }
  } finally {
    await reader.cancel();
  }
}

export class FlotillaPrivateClient {
  private options: Options;
  private url: string;
  readonly chat = { completions: { create: this.create.bind(this) } };

  constructor(options: Options) {
    this.options = options;
    const proxy = "proxyURL" in options;
    const url = new URL(proxy ? options.proxyURL : options.baseURL);
    if (!options.apiKey || !["http:", "https:"].includes(url.protocol) || url.username || url.password)
      throw new Error("invalid transport configuration");
    const local = ["localhost", "127.0.0.1"].includes(url.hostname);
    if (url.search || url.hash) throw new Error("invalid transport URL");
    if (!local && url.protocol === "http:") throw new Error("remote coordinators require HTTPS");
    if (proxy && !local)
      throw new Error("proxy must be on loopback");
    if (!proxy && (!options.wasm || !options.policy)) throw new Error("missing local verifier");
    this.url = url.href.replace(/\/$/, "").replace(/\/v1$/, "");
  }

  private async request(path: string, body?: object) {
    const response = await fetch(this.url + "/v1/" + path, {
      method: body ? "POST" : "GET", redirect: "error",
      headers: { Authorization: "Bearer " + this.options.apiKey, "Content-Type": "application/json" },
      body: body && JSON.stringify(body)
    });
    if (!response.ok) throw new Error("HTTP " + response.status);
    return response;
  }

  private async *stream(chat: ChatRequest): AsyncGenerator<Chunk> {
    const options = this.options;
    if ("proxyURL" in options) {
      for await (const data of events(await this.request("chat/completions", chat))) {
        if (data === "[DONE]") return;
        const item = JSON.parse(data);
        if (item.error) throw new Error(item.error.message);
        yield item;
      }
      throw new Error("TruncatedStream");
    }
    const { wasm, policy } = options;
    const response = await this.request("sealed/providers?model=" + encodeURIComponent(chat.model));
    const listing = await readListing(response);
    const provider = listing.data.find((provider: object) => {
      try {
        return JSON.parse(wasm.verify_provider_attestation_json(JSON.stringify({ policy, provider }))).verified === true;
      } catch { return false; }
    });
    if (!provider) throw new Error("no locally verified v3 provider");
    const sealed = JSON.parse(wasm.seal_request_v3_json(JSON.stringify({
      provider, policy, chat, require_post_quantum: options.requirePostQuantum ?? true,
      padding_profile: options.paddingProfile ?? "standard"
    })));
    if (sealed.error || !sealed.job_id) throw new Error("sealing failed");
    let ended = false;
    try {
      for await (const data of events(await this.request("sealed/chat/completions", sealed))) {
        if (data === "[DONE]") throw new Error("TruncatedStream");
        const chunk = JSON.parse(data);
        if (chunk.object !== "flotilla.sealed.chunk") throw new Error("TruncatedStream");
        const plain = JSON.parse(wasm.open_chunk_v3_json(JSON.stringify({ job_id: sealed.job_id, chunk })));
        if (plain.error) throw new Error(plain.error);
        ended = plain.last === true;
        yield { object: "chat.completion.chunk", model: chat.model, choices: [
          { index: 0, delta: { content: plain.delta }, finish_reason: plain.finish_reason }
        ] };
        if (ended) return;
      }
      throw new Error("TruncatedStream");
    } finally {
      if (!ended) {
        try { wasm.open_chunk_v3_json(JSON.stringify({ job_id: sealed.job_id, chunk: null })); }
        catch { /* The Rust decoder drops incomplete streams on close. */ }
      }
    }
  }

  create(chat: ChatRequest & { stream: true }): Promise<AsyncGenerator<Chunk>>;
  create(chat: ChatRequest & { stream?: false }): Promise<Completion>;
  create(chat: ChatRequest): Promise<Completion | AsyncGenerator<Chunk>>;
  async create(chat: ChatRequest): Promise<Completion | AsyncGenerator<Chunk>> {
    if (chat.stream) return this.stream(chat);
    if ("proxyURL" in this.options) return (await this.request("chat/completions", chat)).json();
    let content = "", finish: string | null = null;
    for await (const chunk of this.stream({ ...chat, stream: true })) {
      content += chunk.choices[0].delta.content;
      finish = chunk.choices[0].finish_reason;
    }
    return { object: "chat.completion", model: chat.model, choices: [
      { index: 0, message: { role: "assistant", content }, finish_reason: finish }
    ] };
  }
}
