import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { sandboxArguments } from './development.mjs';
import { policy, normalizeEpisodeBudget, correct, toolResult, hash } from './evaluation-core.mjs';
const execute=promisify(execFile);

function applyContainerBudget(args,budget) {
  const runIdx=args.indexOf('run');
  const memoryFlag=`--memory=${budget.maxMemoryMb}m`;
  const memoryIdx=args.findIndex(arg=>arg.startsWith('--memory='));
  if(memoryIdx>=0)args[memoryIdx]=memoryFlag;
  else args.splice(runIdx+1,0,memoryFlag);
  const cpusFlag=`--cpus=${budget.maxCpus}`;
  const cpusIdx=args.findIndex(arg=>arg.startsWith('--cpus='));
  if(cpusIdx>=0)args[cpusIdx]=cpusFlag;
  else args.splice(runIdx+1,0,cpusFlag);
  return args;
}

export async function evaluateWorker(image,snapshot,tasks,options={}) {
  const budget=normalizeEpisodeBudget(options.budget);
  const spawnProcess=options.spawn??spawn;
  const runCleanup=options.execFile??execute;
  const buildArgs=options.sandboxArguments??sandboxArguments;
  const now=options.clock??(()=>performance.now());
  const name='arkhe-eval-'+randomUUID(), args=applyContainerBudget(buildArgs(image,name,snapshot,{id:'arkhe-agent'}),budget);
  args.splice(args.indexOf('run')+1,0,'--interactive');
  args.splice(args.indexOf('-c')+1,3,'cp -R /input/. /work/ && cargo build --locked --offline -p arkhe-agent --bin arkhe-eval-worker >&2 && exec /work/target/debug/arkhe-eval-worker');
  const child=spawnProcess('podman',args,{windowsHide:true,stdio:['pipe','pipe','pipe']});
  let failure,waiting,queued=[],outputBytes=0,stderrBytes=0,stderr='';
  const fail=error=>{failure??=error; if(waiting){const next=waiting;waiting=null;next.reject(failure);} child.kill();};
  child.on('error',()=>fail(Error('sandbox-start-failed')));
  child.on('exit',()=>{failure??=Error('worker-exited');if(waiting){const next=waiting;waiting=null;next.reject(failure);}});
  child.stdin.on('error',()=>fail(Error('worker-input-failed')));
  child.stdout.on('data',buffer=>{outputBytes+=buffer.length;if(outputBytes>budget.maxStdoutBytes)fail(Error('episode-budget-exceeded:worker-output-limit'));});
  child.stderr.on('data',buffer=>{stderrBytes+=buffer.length;if(stderrBytes>budget.maxStdoutBytes)fail(Error('episode-budget-exceeded:worker-build-output-limit'));else stderr+=buffer.toString();});
  const lines=createInterface({input:child.stdout});
  lines.on('line',line=>{
    if(Buffer.byteLength(line)>budget.maxLineBytes)return fail(Error('episode-budget-exceeded:worker-message-limit'));
    if(waiting){const next=waiting;waiting=null;next.resolve(line);}else {queued.push(line);if(queued.length>2)fail(Error('unsolicited-worker-output'));}
  });
  function read(timeout,timeoutError='worker-timeout') {
    if(failure)return Promise.reject(failure);
    if(queued.length)return Promise.resolve(queued.shift());
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>fail(Error(timeoutError)),timeout);
      waiting={resolve:line=>{clearTimeout(timer);resolve(line);},reject:error=>{clearTimeout(timer);reject(error);}};
    });
  }
  const sessionTimer=setTimeout(()=>fail(Error('session-timeout')),policy.sessionTimeoutMs);
  const outcomes={},episodeBudgets={}; let toolCalls=0;
  try {
    if(JSON.parse(await read(policy.buildTimeoutMs)).ready!=='arkhe-eval-worker/v1')throw Error('invalid-worker-protocol');
    for(const item of tasks) {
      const episodeStart=now(),deadline=episodeStart+budget.episodeTimeoutMs,observations=[],readKeys=new Set();let calculated=false;
      for(let call=0;call<=policy.maxToolCalls;call++) {
        const id=item.id+':'+call;
        child.stdin.write(JSON.stringify({id,task:item.task,observations})+'\n');
        const remaining=deadline-now(); if(remaining<=0)throw Error('episode-budget-exceeded:episode-timeout');
        const message=JSON.parse(await read(remaining,'episode-budget-exceeded:episode-timeout'));
        if(message.id!==id||!message.response||typeof message.response!=='object')throw Error('invalid-worker-response');
        const response=message.response;
        if(Object.hasOwn(response,'answer')||response.abstain) {outcomes[item.id]=correct(item,response)&&(item.domain!=='tools'||(readKeys.size===item.task.keys.length&&calculated));break;}
        if(call===policy.maxToolCalls){outcomes[item.id]=false;break;}
        try {
          const result=toolResult(item,response);
          if(response.tool==='read')readKeys.add(response.key);
          if(response.tool==='calculate'&&readKeys.size===item.task.keys.length&&response.operation===item.task.operation&&JSON.stringify([...response.values].sort((a,b)=>a-b))===JSON.stringify(Object.values(item.vault).sort((a,b)=>a-b)))calculated=true;
          observations.push({tool:response.tool,result});toolCalls++;
        }
        catch {outcomes[item.id]=false;break;}
      }
      const elapsedMs=Math.max(0,Math.round((now()-episodeStart)*1000)/1000);
      if(elapsedMs>budget.episodeTimeoutMs)throw Error('episode-budget-exceeded:episode-timeout');
      episodeBudgets[item.id]=Object.freeze({budget,elapsedMs,withinBudget:true});
    }
    return {outcomes,toolCalls,buildLogDigest:hash(stderr),episodeBudgets};
  } finally {
    clearTimeout(sessionTimer); lines.close(); child.stdin.end(); child.kill();
    const engine=args.slice(0,args.indexOf('run'));
    await runCleanup('podman',[...engine,'rm','-f',name],{windowsHide:true,timeout:15000,maxBuffer:budget.maxLineBytes});
  }
}
