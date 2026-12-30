"use strict";
// SPDX-License-Identifier: Apache-2.0
// Uses Node's built-in Ed25519 verifier. No registry, Kubernetes client or external module.
const fs = require("node:fs");
const crypto = require("node:crypto");
const {generate} = require("../../kyverno/policies.cjs");

function need(ok) { if (!ok) throw new Error("unverified"); }
function decode(s) {
  const b = Buffer.from(s, "base64");
  need(b.toString("base64") === s);
  return b;
}
function subject(x) {
  return {image:x.image, deploymentUID:x.deploymentUID, assessmentUID:x.assessmentUID, serviceUID:x.serviceUID};
}
function signedEnvelope(key, proof) {
  const raw = decode(proof.Payload), sig = decode(proof.Signature);
  need(sig.length === 64 && raw.length <= 16384 && crypto.verify(null, raw, key, sig));
  const r = JSON.parse(raw.toString("utf8")), s = r.scope;
  const canonical = {schema:r.schema, advisory:r.advisory, component:r.component,
    affected:r.affected, fixed:r.fixed, scope:{run:s.run, namespace:s.namespace,
      blue:subject(s.blue), green:subject(s.green), attestationSHA256:s.attestationSHA256,
      drainAllowed:s.drainAllowed}, mode:r.mode, generation:r.generation,
    issuedAt:r.issuedAt, expiresAt:r.expiresAt};
  need(Number.isSafeInteger(r.generation) && r.generation > 0 &&
       Buffer.from(JSON.stringify(canonical)).equals(raw));
  return r;
}

function check(request) {
  const bytes = decode(request.signer);
  need(bytes.length === 32);
  const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), bytes]);
  const key = crypto.createPublicKey({type:"spki", format:"der", key:der});
  const policies = generate(request.kyverno).items;
  return {policies, rules:request.proofs.map(p => signedEnvelope(key,p))};
}
module.exports = {check};
if (require.main === module) {
  try {
    process.stdout.write(JSON.stringify(check(JSON.parse(fs.readFileSync(0, "utf8")))));
  } catch {
    process.stderr.write("Invalid policy input or advisory\n");
    process.exitCode = 2;
  }
}
