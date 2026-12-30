"use strict";
// Input on stdin only. No signing material, mutation of Git or API calls.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { manifests } = require("../../kyverno/policies.cjs");
const NS = "trg31-bg", ROLE = "trg31.io/target", RUN = "trg31.io/run", GEN = "trg31.io/generation";
const digest=b=>crypto.createHash("sha256").update(b).digest("hex");
function need(cond,msg){ if (!cond) throw new Error(msg); }
function pins(registry){
  need(/^trg31[a-z0-9]{1,44}\.azurecr\.io$/.test(registry),"private lab registry");
  const raw=fs.readFileSync(path.join(__dirname,"../../evidence/blue-preflight.json"));
  need(digest(raw)==="ee5669fe2f3770477dd8cbd4f4547312d31248d9b3ed6c46fdb4b35ccff9aca4","lab manifests");
  const img = {};
  for (const k of ["blue","green"])
    img[k]=registry+"/trg/ingress-nginx/controller@sha256:"+manifests[k];
  for (const item of JSON.parse(raw).output.images) {
    if (!["trg/bg-bench","trg/bg-gate"].includes(item.repository)) continue;
    need(item.platform==="linux/amd64" && /^sha256:[a-f0-9]{64}$/.test(item.manifest),"digest");
    const ref=registry+"/"+item.repository+"@"+item.manifest;
    if(item.repository==="trg/bg-gate") img.gate=ref;
    else img.proxy=img.backend=ref;
  }
  need(img.gate && img.backend,"images");
  return img;
}
function build(c,revoked=false){
  const img=pins(c.registry), q=JSON.stringify;
  need(/^[a-z][a-z0-9-]{1,28}[a-z0-9]$/.test(c.run),"scope");
  need(Number.isSafeInteger(c.generation)&&c.generation>0,"generation");
  need(/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PUBLIC KEY-----\n?$/.test(c.publicKey),"public key");
  const key=crypto.createPublicKey(c.publicKey);
  need(key.asymmetricKeyType==="ec" && key.export({format:"der",type:"spki"}).toString("hex").startsWith("3059301306072a8648ce3d020106082a8648ce3d03010703420004"),"lab Cosign P-256");
  const labels='object.metadata.labels';
  const binding=["blue","green","proxy","backend"].map(k=>
    '('+labels+'["'+ROLE+'"]=='+q(k)+' && object.spec.serviceAccountName=='+q(k)+
    ' && object.spec.containers[0].name=='+q(["blue","green"].includes(k)?"controller":"app")+
    ' && object.spec.containers[0].image=='+q(img[k])+
    (k==="blue"?' && has(object.spec.initContainers) && object.spec.initContainers.size()==1 && object.spec.initContainers[0].name=="trg31-gate" && object.spec.initContainers[0].image=='+q(img.gate):
       ' && (!has(object.spec.initContainers) || object.spec.initContainers.size()==0)')+')');
  const validations=[
   {expression:'object.metadata.namespace=="'+NS+'" && '+labels+'["'+RUN+'"]=='+q(c.run)+' && object.spec.containers.size()==1 && (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.size()==0) && ('+binding.join(" || ")+')',message:"TRG-K-BINDING"},
   {expression:"images.containers.size() > 0 && images.containers.all(i, verifyImageSignatures(i,[attestors.lab]) > 0) && images.initContainers.all(i,verifyImageSignatures(i,[attestors.lab]) > 0)",message:"TRG-K-SIGNATURE"}];
  if(revoked) validations.unshift({expression:"object.spec.containers.all(i, i.image!="+q(img.blue)+")",message:"TRG-K-REVOKED-BLUE"});
  return {
    apiVersion:"policies.kyverno.io/v1",kind:"ImageValidatingPolicy",
    metadata:{name:"trg31-authorize",labels:{[RUN]:c.run,"trg31.io/trg-policy":"temporary"},
      annotations:{[GEN]:String(c.generation),"trg31.io/state":revoked?"REVOKED":"TRUSTED"}},
    spec:{failurePolicy:"Fail",validationActions:["Deny"],
      autogen:{podControllers:{controllers:[]}},
      evaluation:{admission:{enabled:true},background:{enabled:false}},
      matchConstraints:{namespaceSelector:{matchLabels:{"kubernetes.io/metadata.name":NS}},
       resourceRules:[{apiGroups:[""],apiVersions:["v1"],operations:["CREATE","UPDATE"],
         resources:["pods","pods/ephemeralcontainers"]}]},
      matchImageReferences:[{glob:"*"}],
      credentials:{providers:["default"],secrets:["trg31-kyverno-read"],allowInsecureRegistry:false},
      attestors:[{name:"lab",cosign:{key:{data:c.publicKey},ctlog:{insecureIgnoreTlog:true}}}],
      validationConfigurations:{mutateDigest:false,verifyDigest:true,required:true},validations}};
}
function patch(c) {
  const prior=build(c), m=c.live && c.live.metadata;
  need(c.live.apiVersion===prior.apiVersion && c.live.kind===prior.kind &&
    m.name===prior.metadata.name && !m.deletionTimestamp && m.labels[RUN]===c.run &&
    /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(m.uid) && m.uid===c.uid &&
    typeof m.resourceVersion==="string" && m.resourceVersion,"policy identity");
  need(m.annotations[GEN]===String(c.generation)&&m.annotations["trg31.io/state"]==="TRUSTED" &&
    c.revoke===pins(c.registry).blue && c.nextGeneration>c.generation,"withdrawal");
  function inspect(actual,expected){
    if(Array.isArray(expected)) need(Array.isArray(actual) && actual.length===expected.length,"array length");
    if(expected && typeof expected==="object") for (const k of Object.keys(expected))inspect(actual[k],expected[k]);
    else need(actual===expected,"policy drift");
  }
  inspect(c.live.spec,prior.spec);
  const desired=build({...c,generation:c.nextGeneration},true);
  const test=(path,value)=>({op:"test",path,value});
  return [test("/metadata/uid",m.uid),test("/metadata/resourceVersion",m.resourceVersion),
    test("/metadata/annotations/trg31.io~1generation",String(c.generation)),
    test("/metadata/annotations/trg31.io~1state","TRUSTED"),test("/spec",c.live.spec),
    {op:"replace",path:"/metadata/annotations/trg31.io~1generation",value:String(c.nextGeneration)},
    {op:"replace",path:"/metadata/annotations/trg31.io~1state",value:"REVOKED"},
    {op:"replace",path:"/spec",value:desired.spec}];
}
function dry(c){
  const k=c.role,img=pins(c.registry);
  need(["blue","green","proxy","backend"].includes(k) && /^[a-z][a-z0-9-]{1,28}[a-z0-9]$/.test(c.run),"probe");
  const ctr=(name,image)=>({name,image,command:["/bin/false"],securityContext:{
    runAsNonRoot:true,allowPrivilegeEscalation:false,capabilities:{drop:["ALL"]},seccompProfile:{type:"RuntimeDefault"}}});
  const spec={serviceAccountName:k,automountServiceAccountToken:false,restartPolicy:"Never",
    containers:[ctr(["blue","green"].includes(k)?"controller":"app",img[k])]};
  if(k==="blue")spec.initContainers=[ctr("trg31-gate",img.gate)];
  return {apiVersion:"v1",kind:"Pod",metadata:{name:"trg31-dry-"+k,namespace:NS,
      labels:{[ROLE]:k,[RUN]:c.run}},spec};
}
if(require.main===module){
  const c=JSON.parse(fs.readFileSync(0,"utf8").replace(/^\uFEFF/,""));
  const fn={initial:build,revoke:patch,dry,images:c=>pins(c.registry)}[process.argv[2]];
  need(typeof fn==="function","action");
  process.stdout.write(JSON.stringify(fn(c))+"\n");
}
module.exports={build,pins,patch,dry};
