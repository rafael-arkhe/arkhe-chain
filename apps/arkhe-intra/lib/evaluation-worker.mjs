import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { sandboxArguments } from './development.mjs';
import {
  policy,
  correct,
  toolResult,
  hash,
  episodeBudgetPolicy,
  parseContainerMemoryBytes,
  buildEpisodeBudgetReport,
} from './evaluation-core.mjs';
const execute=promisify(execFile);

async function sampleContainerMemory(name,engine,execCommand,readContainerMemory) {
  try {
    if(typeof readContainerMemory==='function') {
      const sample=await readContainerMemory(name,engine);
      const usageBytes=parseContainerMemoryBytes(sample);
      return {usageBytes,source:usageBytes===null?'unavailable':'custom-sampler'};
    }
    const {stdout}=await execCommand('podman',[...engine,'stats','--no-stream','--format','{{.MemUsage}}',name],{windowsHide:true,timeout:2000,maxBuffer:16384});
    const usageBytes=parseContainerMemoryBytes(stdout);
    return {usageBytes,source:usageBytes===null?'unavailable':'podman-stats'};
  } catch {
    return {usageBytes:null,source:'unavailable'};
  }
}

export async function evaluateWorker(image,snapshot,tasks,options={}) {
  const clock=typeof options.now==='function'?options.now:()=>performance.now();
  const spawnProcess=typeof options.spawnProcess==='function'?options.spawnProcess:spawn;
  const execCommand=typeof options.execCommand==='function'?options.execCommand:execute;
  const buildArgs=typeof options.buildArgs==='function'?options.buildArgs:sandboxArguments;
  const budget={...episodeBudgetPolicy,...(options.budget||{})};
  const name='arkhe-eval-'+randomUUID(), args=buildArgs(image,name,snapshot,{id:'arkhe-agent'});
  args.splice(args.indexOf('run')+1,0,'--interactive');
  args.splice(args.indexOf('-c')+1,3,'cp -R /input/. /work/ && cargo build --locked --offline -p arkhe-agent --bin arkhe-eval-worker >&2 && exec /work/target/debug/arkhe-eval-worker');
  const child=spawnProcess('podman',args,{windowsHide:true,stdio:['pipe','pipe','pipe']});
  let failure,waiting,queued=[],outputBytes=0,stderrBytes=0,maxLineBytesObserved=0,stderr='';
  const fail=error=>{failure??=error; if(waiting){const next=waiting;waiting=null;next.reject(failure);} child.kill();};
  child.on('error',()=>fail(Error('sandbox-start-failed')));
  child.on('exit',()=>{failure??=Error('worker-exited');if(waiting){const next=waiting;waiting=null;next.reject(failure);}});
  child.stdin.on('error',()=>fail(Error('worker-input-failed')));
  child.stdout.on('data',buffer=>{outputBytes+=buffer.length;if(outputBytes>episodeBudgetPolicy.maxOutputBytes)fail(Error('worker-output-limit'));});
  child.stderr.on('data',buffer=>{stderr+=buffer.toString();stderrBytes=Buffer.byteLength(stderr);if(stderrBytes>episodeBudgetPolicy.maxStderrBytes)fail(Error('worker-build-output-limit'));});
  const lines=createInterface({input:child.stdout});
  lines.on('line',line=>{
    const lineBytes=Buffer.byteLength(line);
    if(lineBytes>maxLineBytesObserved)maxLineBytesObserved=lineBytes;
    if(lineBytes>episodeBudgetPolicy.maxLineBytes)return fail(Error('worker-message-limit'));
    if(waiting){const next=waiting;waiting=null;next.resolve(line);}else {queued.push(line);if(queued.length>2)fail(Error('unsolicited-worker-output'));}
  });
  function read(timeout) {
    if(failure)return Promise.reject(failure);
    if(queued.length)return Promise.resolve(queued.shift());
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>fail(Error('worker-timeout')),timeout);
      waiting={resolve:line=>{clearTimeout(timer);resolve(line);},reject:error=>{clearTimeout(timer);reject(error);}};
    });
  }
  const sessionTimer=setTimeout(()=>fail(Error('session-timeout')),policy.sessionTimeoutMs);
  const outcomes={},taskMeasurements=[]; let toolCalls=0;
  const engine=args.slice(0,args.indexOf('run'));
  try {
    if(JSON.parse(await read(policy.buildTimeoutMs)).ready!=='arkhe-eval-worker/v1')throw Error('invalid-worker-protocol');
    const episodeStartedAt=clock();
    for(const item of tasks) {
      const taskStartedAt=clock(),deadline=taskStartedAt+policy.taskTimeoutMs,observations=[],readKeys=new Set();let calculated=false,taskToolCalls=0;
      for(let call=0;call<=policy.maxToolCalls;call++) {
        const id=item.id+':'+call;
        child.stdin.write(JSON.stringify({id,task:item.task,observations})+'\n');
        const remaining=deadline-clock(); if(remaining<=0)throw Error('task-timeout');
        const message=JSON.parse(await read(remaining));
        if(message.id!==id||!message.response||typeof message.response!=='object')throw Error('invalid-worker-response');
        const response=message.response;
        if(Object.hasOwn(response,'answer')||response.abstain) {outcomes[item.id]=correct(item,response)&&(item.domain!=='tools'||(readKeys.size===item.task.keys.length&&calculated));break;}
        if(call===policy.maxToolCalls){outcomes[item.id]=false;break;}
        try {
          const result=toolResult(item,response);
          if(response.tool==='read')readKeys.add(response.key);
          if(response.tool==='calculate'&&readKeys.size===item.task.keys.length&&response.operation===item.task.operation&&JSON.stringify([...response.values].sort((a,b)=>a-b))===JSON.stringify(Object.values(item.vault).sort((a,b)=>a-b)))calculated=true;
          observations.push({tool:response.tool,result});toolCalls++;taskToolCalls++;
        }
        catch {outcomes[item.id]=false;break;}
      }
      taskMeasurements.push({taskId:item.id,durationMs:Math.max(0,clock()-taskStartedAt),toolCalls:taskToolCalls});
    }
    const episodeDurationMs=Math.max(0,clock()-episodeStartedAt);
    const memory=await sampleContainerMemory(name,engine,execCommand,options.readContainerMemory);
    const episodeBudgetReport=buildEpisodeBudgetReport({
      budget,
      episodeDurationMs,
      taskMeasurements,
      outputBytes,
      stderrBytes,
      maxLineBytesObserved,
      memoryUsageBytes:memory.usageBytes,
      memorySource:memory.source,
    });
    return {outcomes,toolCalls,buildLogDigest:hash(stderr),episodeBudgetReport};
  } finally {
    clearTimeout(sessionTimer); lines.close(); child.stdin.end(); child.kill();
    await execCommand('podman',[...engine,'rm','-f',name],{windowsHide:true,timeout:15000,maxBuffer:65536});
  }
}
