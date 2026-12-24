import tls from "node:tls";
import type { TlsInfo } from "@/lib/types/scan";

function formatDistinguishedName(
  dn: tls.PeerCertificate["subject"] | undefined
): string | null {
  if (!dn) return null;
  const parts = [dn.CN, dn.O].filter((x): x is string => Boolean(x));
  return parts.length > 0 ? parts.join(" — ") : null;
}

/**
 * Performs a read-only TLS handshake to the ALREADY SSRF-validated pinned IP
 * address to inspect certificate metadata, validity window, and negotiated protocol.
 * No HTTP payload or credentials are sent over this socket.
 */
export async function inspectTlsCertificate(
  pinnedAddress: string,
  servername: string,
  port = 443,
  timeoutMs = 5000
): Promise<TlsInfo> {
  const unavailable = (error: string): TlsInfo => ({
    available: false,
    authorized: false,
    authorizationError: null,
    protocol: null,
    cipher: null,
    subject: null,
    issuer: null,
    validFrom: null,
    validTo: null,
    daysRemaining: null,
    sanCount: 0,
    error,
  });

  return new Promise((resolve) => {
    let settled = false;
    const finish = (info: TlsInfo) => {
      if (settled) return;
      settled = true;
      resolve(info);
    };

    let socket: tls.TLSSocket;
    try {
      socket = tls.connect({
        host: pinnedAddress,
        port,
        servername,
        // Read-only cert inspection: we explicitly report socket.authorized and authorizationError
        rejectUnauthorized: false,
        timeout: timeoutMs,
      });
    } catch (err) {
      finish(unavailable(err instanceof Error ? err.message : "Unable to start TLS probe."));
      return;
    }

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish(unavailable("TLS handshake timed out."));
    });

    socket.once("secureConnect", () => {
      try {
        const cert = socket.getPeerCertificate(false);
        const cipher = socket.getCipher();
        const protocol = socket.getProtocol();
        const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
        const daysRemaining = Number.isFinite(validToMs)
          ? Math.floor((validToMs - Date.now()) / (1000 * 60 * 60 * 24))
          : null;
        const sanRaw = cert.subjectaltname ?? "";
        const sanCount = sanRaw
          ? sanRaw.split(",").filter((entry) => entry.trim().length > 0).length
          : 0;

        finish({
          available: Boolean(cert && (cert.subject || cert.valid_to)),
          authorized: socket.authorized,
          authorizationError: socket.authorizationError
            ? String(socket.authorizationError)
            : null,
          protocol: protocol || null,
          cipher: cipher?.name || null,
          subject: formatDistinguishedName(cert.subject),
          issuer: formatDistinguishedName(cert.issuer),
          validFrom: cert.valid_from || null,
          validTo: cert.valid_to || null,
          daysRemaining,
          sanCount,
          error: null,
        });
      } catch {
        finish(unavailable("Unable to read TLS peer certificate metadata."));
      } finally {
        socket.end();
        socket.destroy();
      }
    });

    socket.once("error", (err) => {
      socket.destroy();
      finish(unavailable(err.message || "TLS connection error."));
    });
  });
}
