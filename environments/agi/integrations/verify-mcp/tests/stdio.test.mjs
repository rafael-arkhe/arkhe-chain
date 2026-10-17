import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
test("real MCP stdio tool delegates to WASM and rejects malformed payloads", {timeout:20000}, async()=>{
  const client=new Client({name:"execution-gates",version:"1.0.0"});
  const transport=new StdioClientTransport({command:process.execPath,args:[fileURLToPath(new URL("../dist/index.js",import.meta.url))],stderr:"pipe"});
  try {
    await client.connect(transport);
    const tools=await client.listTools();assert.deepEqual(tools.tools.map(t=>t.name),["verify_artifact"]);
    const result=await client.callTool({name:"verify_artifact",arguments:{kind:"blake3",payloadHex:"616263"}});
    assert.notEqual(result.isError,true);
    assert.equal(JSON.parse(result.content[0].text).digestHex,"6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
    let rejected=false;
    try {rejected=(await client.callTool({name:"verify_artifact",arguments:{kind:"blake3",payloadHex:"ffzz"}})).isError===true;}catch{rejected=true;}
    assert.equal(rejected,true);
    assert.notEqual((await client.callTool({name:"verify_artifact",arguments:{kind:"blake3",payloadHex:""}})).isError,true);
  } finally {await client.close();}
});
