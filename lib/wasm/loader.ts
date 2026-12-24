import type { NormalizedTargetResult, WasmResponseAnalysis } from "@/lib/types/scan";

interface ReconForgeWasmExports {
  memory: WebAssembly.Memory;
  rf_alloc: (len: number) => number;
  rf_dealloc: (ptr: number, len: number) => void;
  rf_normalize_target: (ptr: number, len: number) => bigint;
  rf_analyze_response: (ptr: number, len: number) => bigint;
  rf_sha256: (ptr: number, len: number) => bigint;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let cachedExports: ReconForgeWasmExports | null = null;
let loadPromise: Promise<ReconForgeWasmExports> | null = null;

async function instantiateWasm(): Promise<ReconForgeWasmExports> {
  let bytes: ArrayBuffer;

  if (typeof window === "undefined") {
    // Node.js / Vercel Serverless runtime: load directly from traced public/wasm file
    const fs = await import("node:fs/promises");
    const path = await import("node:path");
    const wasmPath = path.join(process.cwd(), "public", "wasm", "reconforge_core.wasm");
    const buf = await fs.readFile(wasmPath);
    bytes = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer;
  } else {
    // Browser runtime: fetch compiled Rust WebAssembly artifact
    const res = await fetch("/wasm/reconforge_core.wasm", { cache: "force-cache" });
    if (!res.ok) {
      throw new Error(`Failed to load ReconForge WASM module (HTTP ${res.status}).`);
    }
    bytes = await res.arrayBuffer();
  }

  const { instance } = await WebAssembly.instantiate(bytes, {});
  const exportsObj = instance.exports as unknown as ReconForgeWasmExports;
  if (
    !exportsObj.memory ||
    !exportsObj.rf_alloc ||
    !exportsObj.rf_dealloc ||
    !exportsObj.rf_normalize_target ||
    !exportsObj.rf_analyze_response ||
    !exportsObj.rf_sha256
  ) {
    throw new Error("ReconForge WASM module is missing expected exported functions.");
  }
  return exportsObj;
}

async function getExports(): Promise<ReconForgeWasmExports> {
  if (cachedExports) return cachedExports;
  if (!loadPromise) {
    loadPromise = instantiateWasm()
      .then((ex) => {
        cachedExports = ex;
        return ex;
      })
      .catch((err) => {
        loadPromise = null;
        throw err;
      });
  }
  return loadPromise;
}

function invokeWasmString(
  exportsObj: ReconForgeWasmExports,
  fn: (ptr: number, len: number) => bigint,
  input: string
): string {
  const inputBytes = encoder.encode(input);
  const inPtr = inputBytes.length > 0 ? exportsObj.rf_alloc(inputBytes.length) : 0;

  if (inPtr !== 0 && inputBytes.length > 0) {
    new Uint8Array(exportsObj.memory.buffer, inPtr, inputBytes.length).set(inputBytes);
  }

  let packed: bigint;
  try {
    packed = fn(inPtr, inputBytes.length);
  } finally {
    if (inPtr !== 0 && inputBytes.length > 0) {
      exportsObj.rf_dealloc(inPtr, inputBytes.length);
    }
  }

  const outPtr = Number((packed >> BigInt(32)) & BigInt(0xffffffff));
  const outLen = Number(packed & BigInt(0xffffffff));

  try {
    const outBytes = new Uint8Array(exportsObj.memory.buffer, outPtr, outLen);
    return decoder.decode(outBytes);
  } finally {
    if (outPtr !== 0 && outLen > 0) {
      exportsObj.rf_dealloc(outPtr, outLen);
    }
  }
}

export async function wasmNormalizeTarget(raw: string): Promise<NormalizedTargetResult> {
  const ex = await getExports();
  const jsonText = invokeWasmString(ex, ex.rf_normalize_target, raw);
  return JSON.parse(jsonText) as NormalizedTargetResult;
}

export async function wasmAnalyzeResponse(payload: {
  isHttps: boolean;
  headers: Record<string, string>;
  setCookies: string[];
  bodySample: string;
  redirectChain: Array<{ url: string; statusCode: number }>;
  httpProbeFinalUrl: string | null;
}): Promise<WasmResponseAnalysis> {
  const ex = await getExports();
  const jsonText = invokeWasmString(ex, ex.rf_analyze_response, JSON.stringify(payload));
  const parsed = JSON.parse(jsonText) as WasmResponseAnalysis & { error?: string };
  if (parsed.error) {
    throw new Error(`Rust/WASM response analysis error: ${parsed.error}`);
  }
  return parsed;
}

export async function wasmSha256(input: string): Promise<string> {
  const ex = await getExports();
  const jsonText = invokeWasmString(ex, ex.rf_sha256, input);
  const parsed = JSON.parse(jsonText) as { sha256: string };
  return parsed.sha256;
}
