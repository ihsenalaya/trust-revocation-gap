"use strict";
// SPDX-License-Identifier: Apache-2.0
// Test-only, transient keypair. No private material enters the fixture output.
const {generateKeyPairSync,sign} = require("node:crypto");
const {generate} = require("../../kyverno/policies.cjs");
const cfg = JSON.parse(require("node:fs").readFileSync(0,"utf8"));
const {privateKey,publicKey} = generateKeyPairSync("ed25519");
function identity(side) {
  const b = cfg.kyverno.binding[side];
  return {image:cfg.kyverno.images[side], deploymentUID:b.workloadUID,
          assessmentUID:b.assessmentUID, serviceUID:cfg.anchors[side].serviceUID};
}
const scope = {run:cfg.kyverno.run,namespace:"trg31-bg",blue:identity("blue"),green:identity("green"),
               attestationSHA256:cfg.attestationSHA256,drainAllowed:true};
let proofs = [];
for (const [offset,mode] of [[-6,"prepare"],[-4,"drain"],[-2,"full"],[-1,"prepare"],[11,"full"]]) {
  const t = cfg.now + offset;
  const stamp = sec => new Date(sec*1000).toISOString().replace(".000Z","Z");
  const rule = {schema:"trg31-bg-advisory/v1",advisory:"CVE-2025-1974",component:"ingress-nginx/controller",
                affected:"v1.12.0", fixed:"v1.12.1", scope,mode,generation:t*1000000,
                issuedAt:stamp(t),expiresAt:stamp(t+12)};
  const raw = Buffer.from(JSON.stringify(rule));
  proofs.push({Payload:raw.toString("base64"), Signature:sign(null,raw,privateKey).toString("base64")});
}
process.stdout.write(JSON.stringify({
    signer:publicKey.export({type:"spki", format:"der"}).subarray(-32).toString("base64"),
    policies:generate(cfg.kyverno).items,proofs
}));
