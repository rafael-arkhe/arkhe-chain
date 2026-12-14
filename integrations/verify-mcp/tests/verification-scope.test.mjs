import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { verifyArtifact } from "../dist/tools/verify-artifact.js";
import { verifyMmr } from "../dist/tools/verify-mmr.js";

test("canonicalization of a claim with a bogus signature never declares verification",async()=>{
  const claim={instanceID:"urn:test",claim_generator_info:[],signature:"not-a-signature",created_assertions:[]};
  const result=await verifyArtifact({kind:"c2pa",json:JSON.stringify(claim)});
  assert.equal(result.status,"CANONICALIZED");assert.equal(result.operation,"C2PA_CLAIM_CANONICALIZATION");
  assert.equal(Object.hasOwn(result,"valid"),false);
  for(const key of ["verification","signatureVerification","provenanceVerification","policyAuthorization"])assert.equal(result[key],"NOT_PERFORMED");
  assert.equal(result.authority,false);
});

test("malformed claims and unsupported verification requests fail",async()=>{
  await assert.rejects(verifyArtifact({kind:"c2pa",json:'{}'}));
  await assert.rejects(verifyArtifact({kind:"c2pa",json:'{'}));
  await assert.rejects(verifyArtifact({kind:"signature",json:'{}'}));
  await assert.rejects(verifyArtifact({kind:"blake3",payloadHex:"00",signature:"pretend"}));
  await assert.rejects(verifyArtifact({kind:"blake3",payloadHex:"00".repeat(65537)}));
});

const unified=JSON.parse(await readFile(new URL("../../../tests/vectors/akg_unified_v1.json",import.meta.url),"utf8"));
const vp=unified.akg_mmr_v2.valid_proof;
const validRequest=()=>({
  profile:"AKG-MMR-v2",
  leafHex:vp.leaf_hex,
  leafIndex:vp.leaf_index,
  leafCount:vp.total_leaves,
  expectedRootHex:unified.akg_mmr_v2.root_hex,
  proof:{hashesHex:[...vp.hashes_hex],directions:[...vp.directions]},
});

test("real WASM verifies committed AKG-MMR-v2 inclusion vector without authenticating its root",async()=>{
  const result=await verifyMmr(validRequest());
  assert.equal(result.schema,"arkhe-mmr-inclusion-result/v2");
  assert.equal(result.profile,"AKG-MMR-v2");
  assert.equal(result.status,"PROOF_VALID");
  assert.equal(result.inclusionVerified,true);
  assert.equal(result.checkpointAuthentication,"NOT_PERFORMED");
  assert.equal(result.authority,false);
});

test("changed leaf, root or proof hash cannot pass the original AKG-MMR-v2 inclusion proof",async()=>{
  const input=validRequest();
  for(const change of [r=>{r.leafHex="ff".repeat(32);},r=>{r.expectedRootHex=unified.akg_mmr_v2.invalid_root_hex;},r=>{r.proof.hashesHex[0]="ff".repeat(32);}]){
    const bad=structuredClone(input);change(bad);
    assert.equal((await verifyMmr(bad)).inclusionVerified,false);
  }
});

test("unversioned v1 payloads, mismatched leaf counts, and malformed inputs fail closed",async()=>{
  const good=validRequest();
  for(const input of [
    // Unversioned v1 step array
    {leafHex:good.leafHex,leafCount:good.leafCount,expectedRootHex:good.expectedRootHex,proof:[{kind:"node",direction:"left",hashHex:"00".repeat(32)}]},
    // Wrong profile
    {...good,profile:"arkhe-mmr@1"},
    // Mismatched leafCount / out-of-bounds leafIndex / malformed fields
    {...good,leafCount:0},
    {...good,leafCount:0x100000000},
    {...good,leafIndex:good.leafCount},
    {...good,leafCount:8},
    {...good,expectedRootHex:"00"},
    {...good,leafHex:"zz"},
    {...good,proof:{hashesHex:Array(129).fill("00".repeat(32)),directions:Array(129).fill("left")}},
    {...good,proof:{hashesHex:good.proof.hashesHex,directions:["up","left","bag_peak_1"]}},
    {...good,valid:true},
  ]){
    await assert.rejects(verifyMmr(input));
  }
});
