export type Severity = "critical" | "high" | "medium" | "low" | "info" | "pass";

export type RiskTone = "strong" | "good" | "warning" | "critical";

export interface NormalizedTargetResult {
  valid: boolean;
  rawInput: string;
  normalizedUrl: string;
  scheme: string;
  hostname: string;
  domain: string;
  port: number | null;
  path: string;
  isIpLiteral: boolean;
  error: string | null;
}

export interface HeaderCheckResult {
  key: string;
  name: string;
  present: boolean;
  value: string | null;
  status: "good" | "warning" | "missing";
  notes: string[];
  directives: Record<string, string>;
}

export interface DisclosureItem {
  header: string;
  value: string;
  hasVersion: boolean;
  category: string;
  note: string;
}

export interface CookieAnalysis {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  hasHostPrefix: boolean;
  hasSecurePrefix: boolean;
  path: string | null;
  domain: string | null;
  issues: string[];
  status: "good" | "warning";
}

export interface CorsObservation {
  allowOrigin: string | null;
  allowCredentials: boolean;
  allowMethods: string | null;
  allowHeaders: string | null;
  exposeHeaders: string | null;
  status: "good" | "warning" | "info";
  notes: string[];
}

export interface TechHint {
  name: string;
  category: string;
  confidence: "High" | "Medium" | "Low";
  evidence: string;
}

export interface RedirectHop {
  url: string;
  statusCode: number;
}

export interface RedirectSummary {
  hopCount: number;
  httpRedirectsToHttps: boolean | null;
  hasDowngrade: boolean;
  isLongChain: boolean;
  crossDomainHops: number;
  finalScheme: string;
  notes: string[];
}

export interface WasmResponseAnalysis {
  engine: string;
  headerSha256: string;
  bodySha256: string;
  headerCount: number;
  securityHeaders: HeaderCheckResult[];
  disclosures: DisclosureItem[];
  cookies: CookieAnalysis[];
  cors: CorsObservation;
  technologies: TechHint[];
  redirectSummary: RedirectSummary;
}

export interface TlsInfo {
  available: boolean;
  authorized: boolean;
  authorizationError: string | null;
  protocol: string | null;
  cipher: string | null;
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  sanCount: number;
  error: string | null;
}

export interface DnsRecords {
  A: string[];
  AAAA: string[];
  CNAME: string[];
  MX: string[];
  NS: string[];
  TXT: string[];
}

export interface ScanTelemetryResponse {
  target: string;
  hostname: string;
  domain: string;
  finalUrl: string;
  isHttps: boolean;
  statusCode: number;
  responseTimeMs: number;
  probeDurationMs: number;
  bytesRead: number;
  truncated: boolean;
  scannedAt: string;
  headers: Record<string, string>;
  redirectChain: RedirectHop[];
  httpRedirectChain: RedirectHop[];
  tls: TlsInfo;
  dns: DnsRecords;
  wasmAnalysis: WasmResponseAnalysis;
  serverEngine: string;
}

export interface Finding {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  status: string;
  whyItMatters: string;
  evidence: string;
  recommendation: string;
  confidence: string;
}

export interface ScoreFactor {
  direction: "positive" | "negative";
  delta: number;
  label: string;
  findingId: string;
}

export interface ScoreBreakdown {
  score: number;
  baseScore: number;
  band: string;
  tone: RiskTone;
  range: string;
  totalDeductions: number;
  factors: ScoreFactor[];
  methodology: string;
}

export interface CategoryRollup {
  category: string;
  status: RiskTone;
  worstSeverity: Severity;
  totalChecks: number;
  passedChecks: number;
  issueChecks: number;
}

export interface PatternObservation {
  type: string;
  title: string;
  detail: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  pass: number;
}

export interface PythonAnalysisResponse {
  engine: string;
  pythonVersion?: string;
  analysisDurationMs: number;
  target: string;
  score: ScoreBreakdown;
  executiveSummary: string;
  findings: Finding[];
  severityCounts: SeverityCounts;
  headerStats: {
    good: number;
    warning: number;
    missing: number;
    total: number;
  };
  categories: CategoryRollup[];
  patterns: PatternObservation[];
  limitations: string[];
  disclaimer: string;
}

export interface CompleteScanResult {
  telemetry: ScanTelemetryResponse;
  analysis: PythonAnalysisResponse;
  pipeline: {
    clientWasmNormalized: boolean;
    serverWasmEngine: string;
    pythonEngine: string;
    pythonVersion: string;
    reportDigestSha256: string;
    totalClientMs: number;
  };
}
