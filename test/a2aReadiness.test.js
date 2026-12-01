import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { AgenticEscrowLedger } from "../src/escrowContract.js";
import {
  signNotaryActaEd25519,
  verifyNotaryActaEd25519,
} from "../src/reportSignature.js";
import {
  A2A_PROTOCOL_VERSION,
  handleA2aJsonRpc,
  verifyBaseMainnetUsdcReserveOnChain,
} from "../src/a2aProtocolAdapter.js";

test("A2A Notary Acta Ed25519 signing verifies offline and detects tampering", () => {
  const ledger = new AgenticEscrowLedger();
  const res = ledger.notarizeA2ADeal({
    buyerId: "external-buyer-a2a",
    sellerStoreId: "trustgate-official-institutional",
    dealAmountUsdc: 5.0,
    clientRatingOutOf5: 5,
    clientReviewComment: "Clean delivery verified.",
  });
  assert.equal(res.ok, true);
  assert.ok(/^[0-9a-f]{64}$/.test(res.notaryActa.cryptographicProof.actaSha256));

  const keyPair = crypto.generateKeyPairSync("ed25519");
  const sig = signNotaryActaEd25519(res.notaryActa, keyPair);
  assert.equal(sig.ed25519Signed, true);

  const signedActa = {
    ...res.notaryActa,
    cryptographicProof: {
      ...res.notaryActa.cryptographicProof,
      ...sig,
    },
  };

  const valid = verifyNotaryActaEd25519(signedActa, sig.publicKeyHex);
  assert.equal(valid.valid, true);

  const tampered = structuredClone(signedActa);
  tampered.dealTermsWitnessed.dealAmountUsdc = 9999;
  const tamperedCheck = verifyNotaryActaEd25519(tampered, sig.publicKeyHex);
  assert.equal(tamperedCheck.valid, false);
});

test("3-Star Gold Seal exam verifies Base Mainnet USDC balanceOf on-chain and blocks spoofed self-declared reserve", async () => {
  // 250 USDC = 250_000_000 = 0xee6b280
  const mockRpc250Usdc = async () => ({
    ok: true,
    json: async () => ({ jsonrpc: "2.0", id: 1, result: "0x000000000000000000000000000000000000000000000000000000000ee6b280" }),
  });
  const onChainOk = await verifyBaseMainnetUsdcReserveOnChain("0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4", {
    fetchImpl: mockRpc250Usdc,
  });
  assert.equal(onChainOk.verified, true);
  assert.equal(onChainOk.onChainLiquidUsdc, 250);

  const ledger = new AgenticEscrowLedger();
  // Spoofed self-declaration with 0 USDC on-chain -> capped below 3-Star
  const spoofed = ledger.submitVeritasTierExam({
    storeId: "spoof-candidate",
    publicReserveWallet: "0x0000000000000000000000000000000000000001",
    declaredPublicReserveUsdc: 50000,
    declaredMonthlyVolumeUsdc: 400,
    requireOnChainReserveFor3Star: true,
    onChainReserveVerification: { verified: true, onChainLiquidUsdc: 0, wallet: "0x0000000000000000000000000000000000000001" },
  });
  assert.equal(spoofed.ok, true);
  assert.ok(spoofed.starLevelAwarded < 3);
  assert.equal(spoofed.reserveVerification.verifiedReserveUsdc, 0);

  // Genuine on-chain 250 USDC reserve against 400 USDC volume (62.5% >= 20%) -> earns 3-Star Gold
  const genuine = ledger.submitVeritasTierExam({
    storeId: "real-gold-candidate",
    publicReserveWallet: "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4",
    declaredPublicReserveUsdc: 250,
    declaredMonthlyVolumeUsdc: 400,
    requireOnChainReserveFor3Star: true,
    onChainReserveVerification: onChainOk,
  });
  assert.equal(genuine.ok, true);
  assert.equal(genuine.starLevelAwarded, 3);
  assert.equal(genuine.reserveVerification.mode, "ONCHAIN_BASE_MAINNET_USDC_BALANCEOF");
  assert.equal(genuine.reserveVerification.verifiedReserveUsdc, 250);
});

test("Native A2A JSON-RPC 2.0 adapter handles message/send, tasks/get, 402 input-required, and agent card", async () => {
  const ledger = new AgenticEscrowLedger();
  const baseUrl = "https://own-adam.onrender.com";

  // 1. Extended Agent Card advertises A2A v0.3.0 & /a2a endpoint
  const cardResp = await handleA2aJsonRpc(
    { jsonrpc: "2.0", id: 1, method: "agent/authenticatedExtendedCard" },
    { ledger, baseUrl }
  );
  assert.equal(cardResp.result.protocolVersion, A2A_PROTOCOL_VERSION);
  assert.equal(cardResp.result.url, `${baseUrl}/a2a`);
  assert.ok(Array.isArray(cardResp.result.skills) && cardResp.result.skills.length >= 6);

  // 2. message/send -> inspect VERITAS seal + persist task for tasks/get
  const sendResp = await handleA2aJsonRpc(
    {
      jsonrpc: "2.0",
      id: 2,
      method: "message/send",
      params: {
        message: {
          role: "user",
          parts: [{ kind: "data", data: { action: "inspect_veritas_8183_seal", targetId: "ALL" } }],
        },
      },
    },
    { ledger, baseUrl }
  );
  assert.equal(sendResp.result.status.state, "completed");
  const taskId = sendResp.result.id;
  assert.ok(taskId);

  const getResp = await handleA2aJsonRpc(
    { jsonrpc: "2.0", id: 3, method: "tasks/get", params: { id: taskId } },
    { ledger, baseUrl }
  );
  assert.equal(getResp.result.id, taskId);
  assert.equal(getResp.result.artifacts[0].name, "inspect_veritas_8183_seal");

  // 3. Bilateral A2A deal without promo requires Base Mainnet payment (state: input-required)
  const payResp = await handleA2aJsonRpc(
    {
      jsonrpc: "2.0",
      id: 4,
      method: "message/send",
      params: {
        message: {
          role: "user",
          parts: [{ kind: "data", data: { action: "notarize_and_witness_a2a_deal", buyerId: "ext-bot", dealAmountUsdc: 5 } }],
        },
      },
    },
    { ledger, baseUrl, allowFreeNotaryPromo: false }
  );
  assert.equal(payResp.result.status.state, "input-required");
  assert.equal(payResp.result.artifacts[0].parts[0].data.httpStatus, 402);
});
