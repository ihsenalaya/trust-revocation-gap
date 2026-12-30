let {generate,manifests}=require("../policies.cjs"), id=0;
const registry="testtest.azurecr.io",images={};
for(let x of ["blue","green","proxy","backend","gate"])images[x]=registry+"/trg/"+x+"@sha256:"+(manifests[x]||"a".repeat(64));
const uid=()=>"00000000-0000-4000-8000-"+String(++id).padStart(12,"0");
const b=()=>({uid:uid(),workloadUID:uid(),assessmentUID:uid(),minGen:1});
const policies=generate({images,arm:"K4",registry,port:8443,servicePort:443,run:"fixture",binding:{blue:b(),green:b()},publicKey:require("fs").readFileSync(process.argv[2],"utf8")});
const p=policies.items.find(x=>x.metadata.name==="trg31-cosign");
delete p.spec.matchConstraints.namespaceSelector;
// This test has no Azure identity or admission namespace resolver.
if(p.spec.failurePolicy!=="Fail" || !p.spec.validationConfigurations.verifyDigest || p.spec.credentials.allowInsecureRegistry!==false)throw Error("policy");
delete p.spec.credentials.providers;
// Static keys generated inside this one loopback run do not publish to Rekor.
// Only this synthetic fixture shares the CLI's explicit private-key test profile.
if (!p.spec.attestors[0].cosign.key.data || p.spec.attestors.length!==1 ||
    !p.spec.attestors[0].cosign.key.data.includes("BEGIN PUBLIC KEY") ||
    !require("fs").realpathSync(process.argv[2]).startsWith("/dev/shm/")) throw Error("local test issuer required");
p.spec.attestors[0].cosign.ctlog={insecureIgnoreTlog:true};
process.stdout.write(JSON.stringify(p));
