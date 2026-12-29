"use strict";
const {generate,manifests}=require("./policies.cjs");
const {extension}=require("./order.cjs");
function need(ok,msg){ if (!ok) throw Error(msg); }
function test(){
 let rows=extension(),count=0;
 const sums=rows.filter(x=>x.famille==="nominal");
 need(rows.length===34&&sums.length===16&&new Set(rows.map(r=>r.id)).size===34,"plan");
 const adj=new Set();
 for(let i=0;i<16;i++)if(i%4)adj.add(sums[i-1].arm+sums[i].arm);
 need(adj.size===12,"ordered transitions");
 for(let i=0;i<4;i++)need(new Set(sums.filter((_,k)=>k%4===i).map(x=>x.arm)).size===4,"balance");
 for(const q of rows.filter(x=>x.paire))need(rows.some(r=>r.id===q.paire&&r.arm===q.arm&&r.tranche===q.tranche),"fault pair");
 let num=0;
 const uuid=()=>"00000000-0000-4000-8000-"+String(++num).padStart(12,"0");
 const make=()=>({uid:uuid(),workloadUID:uuid(),assessmentUID:uuid(),minGen:1});
 const registry="testtest.azurecr.io",images={};
 for(const n of ["proxy","backend","gate","blue","green"])
   images[n]=registry+"/trg/"+n+"@sha256:"+(manifests[n]||"a".repeat(64));
 const testConfig={registry,images,publicKey:"-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----",
    run:"synthetic",arm:"K1",binding:{blue:make(),green:make()},port:8443,servicePort:443};
 for(const arm of ["K1","K2","K3","K4"]){
  const ps=generate({...testConfig,arm}).items;
  need(ps.every(p=>p.spec.matchConstraints.namespaceSelector.matchLabels["kubernetes.io/metadata.name"]==="trg31-bg"),"scope");
  need(ps.filter(p=>p.kind==="GeneratingPolicy").length===(arm==="K1"?0:2),"native");
  need(ps.every(p=>p.kind==="GeneratingPolicy"||p.spec.failurePolicy==="Fail"),"fail");
  const sig=ps.find(p=>p.kind==="ImageValidatingPolicy");
  need(!sig.spec.validationConfigurations.mutateDigest&&sig.spec.validationConfigurations.verifyDigest,"immutable");
  need(JSON.stringify(ps).includes(["K1","K2"].includes(arm)?"system:advisory":"system:controller"),"actor");
  count++;
 }
 for(const change of [x=>x.arm="R",x=>x.publicKey="bad",x=>x.images.blue=x.images.green,x=>x.images.green=x.registry+"/trg/a:tag",
   x=>x.binding.blue.uid=x.binding.green.uid,x=>x.binding.blue.minGen=0,x=>x.port=443,x=>x.images.gate="bad",x=>x.servicePort=8443]){
  let x=JSON.parse(JSON.stringify(testConfig)), rejected=false;
  change(x);
  try{generate(x)}catch{rejected=true}
  need(rejected,"negative control accepted");
  count++;
 }
 return {checks:count,positions:rows.length,nominal:sums.length,orderTransitions:adj.size,scope:"static-render-only"};
}
console.log(JSON.stringify(test()));
