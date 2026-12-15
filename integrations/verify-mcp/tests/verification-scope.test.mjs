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
  profile:vp.profile,
  leafHex:vp.leaf_hex,
  leafIndex:vp.leaf_index,
  totalLeaves:vp.total_leaves,
  expectedRootHex:unified.akg_mmr_v2.root_hex,
  hashes:[...vp.hashes_hex],
  directions:[...vp.directions],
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
  for(const change of [r=>{r.leafHex="ff".repeat(32);},r=>{r.expectedRootHex=unified.akg_mmr_v2.invalid_root_hex;},r=>{r.hashes[0]="ff".repeat(32);}]){
    const bad=structuredClone(input);change(bad);
    assert.equal((await verifyMmr(bad)).inclusionVerified,false);
  }
});

test("MMR rejects unversioned, non-v2, malformed, and oversized inputs fail-closed",async()=>{
  const good=validRequest();
  const missingProfile=structuredClone(good);
  delete missingProfile.profile;
  for(const input of [
    missingProfile,
    {...good,profile:"arkhe-mmr@1"},
    {leafHex:good.leafHex,leafCount:5,expectedRootHex:good.expectedRootHex,proof:[]},
    {...good,totalLeaves:0},
    {...good,leafIndex:5},
    {...good,expectedRootHex:"00"},
    {...good,leafHex:"zz"},
    {...good,hashes:Array(129).fill("00".repeat(32)),directions:Array(129).fill("left")},
    {...good,directions:["up","left","bag_peak_1"]},
    {...good,valid:true},
  ]){
    await assert.rejects(verifyMmr(input));
  }
});
