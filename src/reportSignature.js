/**
 * Public-key (Ed25519) signing and verification for TrustGate MCP Trust Dossiers.
 *
 * Covers the final report content (server, checkedAt, trustScore, verdict, findingsCount, answers),
 * the order identifier (orderId), the payment reference (paymentTxHash), and
 * promotional issuance terms when present.
 * Any independent client can verify the signature with the public key (`publicKeyHex`) and detect
 * any alteration to the report, orderId, or paymentTxHash.
 */

import crypto from "node:crypto";
import { readFileSync } from "node:fs";

export const TRUST_REPORT_SIGNATURE_FORMAT = "MCP_TRUST_V1";
export const NOTARY_ACTA_SIGNATURE_FORMAT = "VERITAS_ACTA_V1";
let cachedSigner;

function loadSigner() {
  const filename = process.env.TRUST_REPORT_SIGNING_KEY_FILE?.trim();
  if (!filename) return null;
  if (cachedSigner?.filename === filename) return cachedSigner;

  let privateKey;
  try {
    privateKey = crypto.createPrivateKey({ key: readFileSync(filename), format: "pem" });
    if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("Unexpected key type.");
  } catch {
    throw new Error("TRUST_REPORT_SIGNING_KEY_FILE must point to a readable Ed25519 private PEM.");
  }
  const { x } = crypto.createPublicKey(privateKey).export({ format: "jwk" });
  const publicKeyHex = Buffer.from(x, "base64url").toString("hex");
  cachedSigner = { filename, privateKey, publicKeyHex };
  return cachedSigner;
}

export function getTrustReportPublicKeyHex() {
  return loadSigner()?.publicKeyHex ?? null;
}

export function getTrustReportSigningMetadata() {
  const publicKeyHex = getTrustReportPublicKeyHex();
  return publicKeyHex ? {
    reportSigning: { algorithm: "Ed25519", publicKeyHex, format: TRUST_REPORT_SIGNATURE_FORMAT },
  } : {};
}

export function computeTrustReportSha256(report) {
  const payload = {
    server: report?.server ?? null,
    checkedAt: report?.checkedAt ?? null,
    trustScore: report?.trustScore ?? null,
    verdict: report?.verdict ?? null,
    findingsCount: report?.findingsCount ?? null,
    answers: report?.answers ?? null,
    issuance: report?.issuance,
  };
  return crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

export function buildCanonicalTrustSealMessage({ serverUrl, reportSha256, orderId = "", paymentTxHash = "" }) {
  const normTx = String(paymentTxHash || "").toLowerCase();
  const normOrder = String(orderId || "");
  return Buffer.from(`${TRUST_REPORT_SIGNATURE_FORMAT}|${serverUrl}|${reportSha256}|${normOrder}|${normTx}`, "utf8");
}

function attachTrustReportSeal(report, { secretMaterial, signerAddress, paymentTxHash } = {}, signer) {
  const effectiveTxHash = paymentTxHash !== undefined ? paymentTxHash : report?.notarySeal?.paymentTxHash ?? null;
  const effectiveSigner =
    signerAddress || report?.notarySeal?.signer || "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
  const serverUrl = report?.server?.url || "";
  const orderId = report?.orderId || "";
  const reportSha256 = computeTrustReportSha256(report);
  const message = buildCanonicalTrustSealMessage({
    serverUrl,
    reportSha256,
    orderId,
    paymentTxHash: effectiveTxHash,
  });
  const signatureHmacSha256 = crypto
    .createHmac("sha256", secretMaterial || "veritas")
    .update(message)
    .digest("hex");

  report.notarySeal = {
    reportSha256,
    ...(signer && {
      algorithm: "Ed25519",
      publicKeyHex: signer.publicKeyHex,
      signatureEd25519Hex: crypto.sign(null, message, signer.privateKey).toString("hex"),
    }),
    signatureHmacSha256,
    signer: effectiveSigner,
    paymentTxHash: effectiveTxHash,
  };
  return report;
}

export function prepareTrustReportSeal(report, options) {
  return attachTrustReportSeal(report, options);
}

export function sealFinalTrustReport(report, options) {
  const signer = loadSigner();
  if (!signer) throw new Error("Dedicated TrustGate report signing key is not configured.");
  return attachTrustReportSeal(report, options, signer);
}

export { sealFinalTrustReport as sealFinalPaidTrustReport };

/**
 * Verifies the signature using the public key obtained from the trusted service.
 */
export function verifyTrustReportEd25519(report, expectedPublicKeyHex) {
  const expectedKey = String(expectedPublicKeyHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectedKey)) {
    return { valid: false, reason: "Expected Ed25519 public key is required." };
  }
  try {
    const seal = report?.notarySeal;
    const serverUrl = report?.server?.url;
    if (!seal || !serverUrl || !report?.answers || !report?.checkedAt) {
      return { valid: false, reason: "Missing required report or notarySeal fields." };
    }
    const recomputedHash = computeTrustReportSha256(report);
    if (recomputedHash !== seal.reportSha256) {
      return { valid: false, reason: "Report content does not match notarySeal.reportSha256." };
    }
    const pubHex = String(seal.publicKeyHex || "").toLowerCase();
    const sigHex = String(seal.signatureEd25519Hex || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex) || !/^[0-9a-f]{128}$/.test(sigHex)) {
      return { valid: false, reason: "Invalid Ed25519 public key or signature format." };
    }
    if (pubHex !== expectedKey) {
      return { valid: false, reason: "Report publicKeyHex does not match expected signer public key." };
    }
    const publicKey = crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(expectedKey, "hex").toString("base64url") },
      format: "jwk",
    });
    const message = buildCanonicalTrustSealMessage({
      serverUrl,
      reportSha256: seal.reportSha256,
      orderId: report?.orderId || "",
      paymentTxHash: seal.paymentTxHash || "",
    });
    const ok = crypto.verify(null, message, publicKey, Buffer.from(sigHex, "hex"));
    return ok
      ? { valid: true, publicKeyHex: pubHex, reportSha256: recomputedHash }
      : { valid: false, reason: "Ed25519 signature verification failed." };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

export function computeNotaryActaSha256(acta) {
  const payload = {
    actaId: acta?.actaId ?? null,
    standard: acta?.standard ?? null,
    serviceId: acta?.serviceId ?? null,
    timestampIso: acta?.timestampIso ?? null,
    buyer: acta?.buyer ?? null,
    seller: acta?.seller ?? null,
    dealTermsWitnessed: acta?.dealTermsWitnessed ?? null,
  };
  return crypto.createHash("sha256").update(JSON.stringify(payload), "utf8").digest("hex");
}

export function buildCanonicalNotaryActaMessage({ actaId = "", actaSha256 = "", chainId = 8453 }) {
  return Buffer.from(`${NOTARY_ACTA_SIGNATURE_FORMAT}|${actaId}|${actaSha256}|${chainId}`, "utf8");
}

/**
 * Signs a VERITAS-8183 A2A Notary Acta with Ed25519 when the dedicated signing key is configured
 * (or when an explicit in-memory Ed25519 key pair is passed for tests).
 */
export function signNotaryActaEd25519(acta, overrideKeyPair = null) {
  const actaSha256 = computeNotaryActaSha256(acta);
  const chainId = Number(acta?.cryptographicProof?.chainId ?? 8453);
  const message = buildCanonicalNotaryActaMessage({
    actaId: acta?.actaId || "",
    actaSha256,
    chainId,
  });

  let privateKey = null;
  let publicKeyHex = null;
  if (overrideKeyPair?.privateKey && overrideKeyPair?.publicKey) {
    privateKey = overrideKeyPair.privateKey;
    const { x } = overrideKeyPair.publicKey.export({ format: "jwk" });
    publicKeyHex = Buffer.from(x, "base64url").toString("hex");
  } else {
    try {
      const signer = loadSigner();
      if (signer) {
        privateKey = signer.privateKey;
        publicKeyHex = signer.publicKeyHex;
      }
    } catch {
      /* signing key optional outside production */
    }
  }

  if (!privateKey || !publicKeyHex) {
    return {
      actaSha256,
      signatureFormat: NOTARY_ACTA_SIGNATURE_FORMAT,
      ed25519Signed: false,
    };
  }

  return {
    actaSha256,
    signatureFormat: NOTARY_ACTA_SIGNATURE_FORMAT,
    ed25519Signed: true,
    algorithm: "Ed25519",
    publicKeyHex,
    signatureEd25519Hex: crypto.sign(null, message, privateKey).toString("hex"),
  };
}

/**
 * Independently verifies a VERITAS-8183 A2A Notary Acta offline using Ed25519 public key.
 */
export function verifyNotaryActaEd25519(acta, expectedPublicKeyHex) {
  const expectedKey = String(expectedPublicKeyHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectedKey)) {
    return { valid: false, reason: "Expected Ed25519 public key (64 hex chars) is required." };
  }
  try {
    const proof = acta?.cryptographicProof;
    if (!acta?.actaId || !proof) {
      return { valid: false, reason: "Missing required actaId or cryptographicProof." };
    }
    const recomputedHash = computeNotaryActaSha256(acta);
    if (recomputedHash !== proof.actaSha256) {
      return { valid: false, reason: "Acta content does not match cryptographicProof.actaSha256." };
    }
    const pubHex = String(proof.publicKeyHex || "").toLowerCase();
    const sigHex = String(proof.signatureEd25519Hex || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex) || !/^[0-9a-f]{128}$/.test(sigHex)) {
      return { valid: false, reason: "Invalid or missing Ed25519 public key / signature on acta." };
    }
    if (pubHex !== expectedKey) {
      return { valid: false, reason: "Acta publicKeyHex does not match expected signer public key." };
    }
    const publicKey = crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(expectedKey, "hex").toString("base64url") },
      format: "jwk",
    });
    const message = buildCanonicalNotaryActaMessage({
      actaId: acta.actaId,
      actaSha256: proof.actaSha256,
      chainId: Number(proof.chainId ?? 8453),
    });
    const ok = crypto.verify(null, message, publicKey, Buffer.from(sigHex, "hex"));
    return ok
      ? { valid: true, actaId: acta.actaId, publicKeyHex: pubHex, actaSha256: recomputedHash }
      : { valid: false, reason: "Ed25519 signature verification failed for A2A Notary Acta." };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}
