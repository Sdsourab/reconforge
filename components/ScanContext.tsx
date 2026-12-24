"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import type {
  CompleteScanResult,
  PythonAnalysisResponse,
  ScanTelemetryResponse,
} from "@/lib/types/scan";
import { wasmNormalizeTarget, wasmSha256 } from "@/lib/wasm/loader";

export type ScanStage =
  | "idle"
  | "normalizing"
  | "probing"
  | "analyzing"
  | "hashing"
  | "complete"
  | "error";

interface ScanContextValue {
  result: CompleteScanResult | null;
  stage: ScanStage;
  stageNote: string;
  error: string | null;
  lastTarget: string;
  runScan: (rawTarget: string, authorized: boolean) => Promise<boolean>;
  clearScan: () => void;
}

const STORAGE_KEY = "reconforge:lastScan:v1";

const ScanContext = createContext<ScanContextValue | null>(null);

export function ScanProvider({ children }: { children: React.ReactNode }) {
  const [result, setResult] = useState<CompleteScanResult | null>(null);
  const [stage, setStage] = useState<ScanStage>("idle");
  const [stageNote, setStageNote] = useState<string>("");
  const [error, setError] = useState<string | null>(null);
  const [lastTarget, setLastTarget] = useState<string>("");

  useEffect(() => {
    try {
      const saved = window.sessionStorage.getItem(STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as CompleteScanResult;
        if (parsed?.telemetry?.target && parsed?.analysis?.score) {
          setResult(parsed);
          setLastTarget(parsed.telemetry.target);
          setStage("complete");
        }
      }
    } catch {
      // Ignore malformed sessionStorage
    }
  }, []);

  const clearScan = useCallback(() => {
    setResult(null);
    setError(null);
    setStage("idle");
    setStageNote("");
    try {
      window.sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore storage access errors
    }
  }, []);

  const runScan = useCallback(async (rawTarget: string, authorized: boolean): Promise<boolean> => {
    setLastTarget(rawTarget);
    setError(null);

    if (!authorized) {
      setStage("error");
      setError("Please confirm you own this domain or have explicit permission to test it.");
      return false;
    }

    const overallStart = performance.now();

    try {
      // Stage 1: Rust -> WebAssembly target normalization in the browser
      setStage("normalizing");
      setStageNote("Validating & normalizing target with Rust/WebAssembly…");
      let normalizedUrl = rawTarget.trim();
      let clientWasmNormalized = false;

      try {
        const wasmNorm = await wasmNormalizeTarget(rawTarget);
        clientWasmNormalized = true;
        if (!wasmNorm.valid) {
          setStage("error");
          setError(wasmNorm.error ?? "Invalid target.");
          return false;
        }
        normalizedUrl = wasmNorm.normalizedUrl;
      } catch (wasmErr) {
        // Surface failure honestly if browser WASM asset fails to load
        setStage("error");
        setError(
          wasmErr instanceof Error
            ? `Rust/WASM validator failed to initialize: ${wasmErr.message}`
            : "Rust/WASM validator failed to initialize."
        );
        return false;
      }

      // Stage 2: Safe SSRF-guarded HTTP/TLS/DNS probe + server Rust/WASM parsing
      setStage("probing");
      setStageNote(`Probing ${normalizedUrl} (SSRF guard, TLS, DNS, headers)…`);
      const probeRes = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: normalizedUrl, authorized: true }),
      });

      const probePayload = (await probeRes.json().catch(() => ({}))) as
        | ScanTelemetryResponse
        | { error?: string };

      if (!probeRes.ok || !("wasmAnalysis" in probePayload)) {
        setStage("error");
        setError(
          ("error" in probePayload && probePayload.error) ||
            `Probe request failed (HTTP ${probeRes.status}).`
        );
        return false;
      }

      // Stage 3: Python 3.12 Serverless Function (rules, risk scoring, anomaly/pattern analysis)
      setStage("analyzing");
      setStageNote("Evaluating security rules & risk score in Python 3.12…");
      const analyzeRes = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(probePayload),
      });

      const analyzePayload = (await analyzeRes.json().catch(() => ({}))) as
        | PythonAnalysisResponse
        | { error?: string };

      if (!analyzeRes.ok || !("score" in analyzePayload)) {
        setStage("error");
        setError(
          ("error" in analyzePayload && analyzePayload.error) ||
            `Python analysis service failed (HTTP ${analyzeRes.status}).`
        );
        return false;
      }

      // Stage 4: Rust/WASM report integrity SHA-256 digest
      setStage("hashing");
      setStageNote("Generating SHA-256 report integrity hash in Rust/WASM…");
      const digestInput = JSON.stringify({
        target: probePayload.finalUrl,
        scannedAt: probePayload.scannedAt,
        score: analyzePayload.score.score,
        headerSha256: probePayload.wasmAnalysis.headerSha256,
        findingIds: analyzePayload.findings.map((f) => `${f.id}:${f.severity}`),
      });
      const reportDigestSha256 = await wasmSha256(digestInput);

      const complete: CompleteScanResult = {
        telemetry: probePayload,
        analysis: analyzePayload,
        pipeline: {
          clientWasmNormalized,
          serverWasmEngine: probePayload.wasmAnalysis.engine,
          pythonEngine: analyzePayload.engine,
          pythonVersion: analyzePayload.pythonVersion ?? "3.12",
          reportDigestSha256,
          totalClientMs: Math.round(performance.now() - overallStart),
        },
      };

      setResult(complete);
      setStage("complete");
      setStageNote("Assessment complete.");
      try {
        window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(complete));
      } catch {
        // Ignore quota errors
      }
      return true;
    } catch (err) {
      setStage("error");
      setError(
        err instanceof Error
          ? err.message
          : "Network error occurred while running the reconnaissance scan."
      );
      return false;
    }
  }, []);

  return (
    <ScanContext.Provider
      value={{ result, stage, stageNote, error, lastTarget, runScan, clearScan }}
    >
      {children}
    </ScanContext.Provider>
  );
}

export function useScan(): ScanContextValue {
  const ctx = useContext(ScanContext);
  if (!ctx) {
    throw new Error("useScan must be used inside <ScanProvider>.");
  }
  return ctx;
}
