"use strict";
// Kyverno v1.20.0. No cluster side effects. Feed + workload identities are pinned before admission.
const NS = "trg31-bg", API = "policies.kyverno.io/v1", KEY = "trg31.io/target";
const manifests = {blue:"14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb",
 green:"5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180"};
function need(ok,msg){ if (!ok) throw Error(msg); }
function metadata(name){ return {name:"trg31-"+name}; }
function policy(kind, name, spec){return {apiVersion:API,kind,metadata:metadata(name),spec};}
function match(resources,operations=["CREATE","UPDATE"]){
 return {namespaceSelector:{matchLabels:{"kubernetes.io/metadata.name":NS}},
   resourceRules:[{apiGroups:[""],apiVersions:["v1"],operations,resources}]};
}
function generate(c) {
 need(/^K[1234]$/.test(c.arm) && /^[a-z][a-z0-9-]{0,40}$/.test(c.run),"scope");
 need(/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PUBLIC KEY-----\n?$/.test(c.publicKey),"lab key");
 need(/^[a-z][a-z0-9]{4,48}\.azurecr\.io$/.test(c.registry),"ACR");
 let seen=new Set(), policies=[], ext=["K3","K4"].includes(c.arm);
 const images={};
 for (const role of ["blue","green","proxy","backend","gate"]) {
   const img = c.images[role];
   need(img.startsWith(c.registry+"/trg/") && /^[a-z0-9./-]+@sha256:[a-f0-9]{64}$/.test(img),"immutable image");
   if(manifests[role])need(img.endsWith("@sha256:"+manifests[role]),"platform drift");
   images[role]=JSON.stringify(img);
 }
 for (const name of ["blue","green"]) {
  const x=c.binding[name];
  for (const f of ["uid","workloadUID","assessmentUID"]) {
    need(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x[f]) && !seen.has(x[f]),"UID");
    seen.add(x[f]);
  }
  need(Number.isSafeInteger(x.minGen)&&x.minGen>=1,"generation");
 }
 need(c.port===8443 && c.servicePort===443,"expected ports, verify runtime");
 const common={failurePolicy:"Fail",validationActions:["Deny"],
  autogen:{podControllers:{enabled:false}},
  evaluation:{admission:{enabled:true},background:{enabled:true}}};
 const pods=match(["pods","pods/ephemeralcontainers"]);
 // No guard on Kubernetes system or on Kyverno/TRG itself. No tag mutation.
 policies.push(policy("ImageValidatingPolicy","cosign", {...common,
   matchConstraints:match(["pods"]),matchImageReferences:[{glob:"*"}],
   credentials:{providers:["azure"],allowInsecureRegistry:false},
   attestors:[{name:"lab",cosign:{key:{data:c.publicKey}}}],
   validationConfigurations:{mutateDigest:false,verifyDigest:true,required:true},
   validations:[{expression:"images.containers.size() > 0 && images.containers.all(i, verifyImageSignatures(i,[attestors.lab]) > 0) && images.initContainers.all(i,verifyImageSignatures(i,[attestors.lab]) > 0)","message":"TRG-K-SIGNATURE"}]}));
 const relation=["blue","green","proxy","backend"].map(role=>
  '(object.metadata.labels["'+KEY+'"]=="'+role+'" && object.spec.serviceAccountName=="'+role+
  '" && object.spec.containers[0].image=='+images[role]+
  (role==="blue"?' && has(object.spec.initContainers) && object.spec.initContainers.size()==1 && object.spec.initContainers[0].image=='+images.gate:
   ' && (!has(object.spec.initContainers) || object.spec.initContainers.size()==0)')+')');
 policies.push(policy("ValidatingPolicy","binding",{...common,matchConstraints:pods,validations:[
  {expression:'object.spec.containers.size()==1 && (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.size()==0) && ('+relation.join(" || ")+')',message:"TRG-K-BINDING"}]}));
 // No cache-backed GlobalContext. Resource API errors are fail-closed.
 for (const side of ["blue","green"]) {
   let b=c.binding[side], name="trg31-decision-"+side;
   const owner=ext?"system:serviceaccount:trg31-bg-system:controller":"system:serviceaccount:trg31-bg-system:advisory";
   const check=(v)=>v+'.metadata.uid=="'+b.uid+'" && '+v+'.data.workloadUID=="'+b.workloadUID+'" && '+
    v+'.data.assessmentUID=="'+b.assessmentUID+'" && '+v+'.data.image=='+images[side]+' && uint('+v+'.data.generation)>='+b.minGen+'u';
   policies.push(policy("ValidatingPolicy","admit-"+side,{...common,
    matchConstraints:match(["pods"],["CREATE"]),
    matchConditions:[{name:"exact",expression:"object.spec.containers.exists(i,i.image=="+images[side]+")"}],
    variables:[{name:"d",expression:'resource.Get("v1","configmaps","trg31-bg","'+name+'")'}],
    validations:[{expression:check("variables.d")+' && variables.d.data.state=="TRUSTED" && variables.d.data.operational=="applied" && variables.d.data.isolation=="open" && timestamp(variables.d.data.decidedAt) <= time.now() && timestamp(variables.d.data.expiresAt)>time.now()+duration("5ms")',message:"TRG-K-DECISION-"+side}]}));
   // Database is seeded before these bindings are installed. Never admit a replacement object.
   policies.push(policy("ValidatingPolicy","channel-"+side,{
    failurePolicy:"Fail",validationActions:["Deny"],evaluation:{admission:{enabled:true},background:{enabled:false}},
    matchConstraints:match(["configmaps"],["CREATE","UPDATE","DELETE"]),
    matchConditions:[{name:"feed",expression:'(request.operation=="DELETE"?oldObject:object).metadata.name=="'+name+'"'}],
    validations:[{expression:'request.operation=="UPDATE" && request.userInfo.username=="'+owner+'" && '+check("object")+
     ' && uint(object.data.generation)>=uint(oldObject.data.generation) && (object.data.generation!=oldObject.data.generation || (object.data.state==oldObject.data.state && object.data.isolation==oldObject.data.isolation && object.data.expiresAt==oldObject.data.expiresAt && object.data.drainUntil==oldObject.data.drainUntil)) && (oldObject.data.state!="REVOKED" || (object.data.state=="REVOKED" && object.data.drainUntil==oldObject.data.drainUntil)) && (oldObject.data.isolation!="full" || object.data.isolation=="full")',
     message:"TRG-K-CHANNEL-"+side}]}));
 }
 if(c.arm!=="K1"){
  for(const full of [false,true]){
   const all={fromEntities:["all"]};
   const deny=full?{ingressDeny:[all],egressDeny:[{toEntities:["all"]}]}:
    {ingressDeny:[{...all,toPorts:[{ports:[{port:String(c.port),protocol:"TCP"}]}]}]};
   const suffix=full?"full":"webhook";
   const network={apiVersion:"cilium.io/v2",kind:"CiliumNetworkPolicy",metadata:{name:"trg31-native-"+suffix},
    spec:{endpointSelector:{matchLabels:{["k8s:"+KEY]:"blue"}},...deny}};
   policies.push(policy("GeneratingPolicy","remediate-"+suffix,{
    matchConstraints:match(["configmaps"]),evaluation:{generateExisting:{enabled:true},synchronize:{enabled:true}},
    matchConditions:[{name:"withdrawn",expression:'object.metadata.name=="trg31-decision-blue" && object.metadata.uid=="'+c.binding.blue.uid+'" && object.data.state=="REVOKED" && object.data.image=='+images.blue+(full?' && object.data.isolation=="full"':'')}],
    generate:[{expression:'generator.Apply("trg31-bg",['+JSON.stringify(network)+'])'}]}));
  }
 }
 return {apiVersion:"v1",kind:"List",items:policies};
}
module.exports={generate,manifests};
if(require.main===module){
 let config=JSON.parse(require("node:fs").readFileSync(process.argv[2],"utf8"));
 console.log(JSON.stringify(generate(config),null,2));
}
