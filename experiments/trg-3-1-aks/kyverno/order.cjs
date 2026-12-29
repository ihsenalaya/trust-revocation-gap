"use strict";
// Append-only amendment. The 898 original positions retain their identifiers.
function extension(){
 const rows=[];
 const push=(phase,block,arm,scenario,control=null)=>{
   const id=["AKS-KY1",phase,block,arm,scenario].join("-");
   rows.push({id,version:"AKS-KY1-"+arm,famille:phase,serie:"kyverno",version_source:"bg.1+ky.1",
     question:"Contribution incrémentale de "+arm,temoin:control||"témoin réseau et application",
     mesure:"décision, admission, refus, débit, transfert, disponibilité, CPU, mémoire, API",
     verdict_attendu:"mesurer indépendamment chaque propriété",stimulus:scenario,contrat:"ky.1",bloc:block,
     paire:control,ordre:rows.length+1,tranche:Math.floor(rows.length/2)+1,slot:rows.length%2+1,
     arm,source:"19d3b7bb60a951c29bf20e89963715da3588b602",status:"NOT_RUN"});
   return id;
 };
 for(const a of ["K1","K2","K3","K4"])push("qualification","Q"+a,a,"signed-negative-dryrun");
 // Williams design. One complete ordinal and first-order carryover balance.
 const orders=[[1,2,4,3],[2,3,1,4],[3,4,2,1],[4,1,3,2]];
 for(let b=0;b<4;b++)for(const a of orders[b])push("nominal","W"+(b+1),"K"+a,"warm");
 for(const [fault,n] of [["kyverno-down",1],["trg-down",3],["agent-down",4]]) {
   for(let a=n;a<=4;a++){
    let id="F"+fault+a, side="K"+a;
    const c=push("panne",id,side,"healthy");
    push("panne",id,side,fault,c);
   }
 }
 return rows;
}
module.exports={extension};
if(require.main===module) for (const r of extension())console.log(JSON.stringify(r));
