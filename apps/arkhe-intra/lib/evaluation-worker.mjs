import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import { sandboxArguments } from './development.mjs';
import { protocol, policy, correct, toolResult, hash, ThresholdLockGuard } from './evaluation-core.mjs';
const execute=promisify(execFile);

function mergeProposedOverride(baseConfig, message) {
  const hasOverride = Object.hasOwn(message, 'thresholds')
    || Object.hasOwn(message, 'policy')
    || Object.hasOwn(message, 'stoppingCriteria')
    || Object.hasOwn(message, 'seeds')
    || Object.hasOwn(message, 'protocolDigest');
  if (!hasOverride) return null;
  const proposed = { ...baseConfig };
  if (Object.hasOwn(message, 'policy') && message.policy && typeof message.policy === 'object') {
    proposed.policy = { ...(baseConfig.policy || {}), ...message.policy };
  }
  if (Object.hasOwn(message, 'thresholds') && message.thresholds && typeof message.thresholds === 'object') {
    if (baseConfig.policy && typeof baseConfig.policy === 'object') {
      proposed.policy = { ...baseConfig.policy, ...message.thresholds };
    } else {
      Object.assign(proposed, message.thresholds);
    }
  }
  if (Object.hasOwn(message, 'stoppingCriteria') && message.stoppingCriteria && typeof message.stoppingCriteria === 'object') {
    proposed.stoppingCriteria = { ...(baseConfig.stoppingCriteria || {}), ...message.stoppingCriteria };
  }
  if (Object.hasOwn(message, 'seeds') && message.seeds && typeof message.seeds === 'object') {
    proposed.seeds = { ...(baseConfig.seeds || {}), ...message.seeds };
  }
  if (Object.hasOwn(message, 'protocolDigest')) {
    proposed.protocolDigest = message.protocolDigest;
  }
  return proposed;
}

export async function evaluateWorker(image,snapshot,tasks,options={}) {
  const runtimePolicy = options.policy ?? policy;
  const runtimeStoppingCriteria = options.stoppingCriteria ?? {
    taskTimeoutMs: runtimePolicy.taskTimeoutMs,
    buildTimeoutMs: runtimePolicy.buildTimeoutMs,
    sessionTimeoutMs: runtimePolicy.sessionTimeoutMs,
    maxToolCalls: runtimePolicy.maxToolCalls,
  };
  const runtimeSeeds = options.seeds ?? { taskCommitment: hash(tasks.map(item => item.id)) };
  const readCurrentConfig = () => {
    const provided = typeof options.getConfig === 'function' ? options.getConfig() : null;
    if (provided && typeof provided === 'object') return provided;
    return { policy: runtimePolicy, stoppingCriteria: runtimeStoppingCriteria, seeds: runtimeSeeds };
  };
  const initialConfig = readCurrentConfig();
  const protocolDigest = options.protocolDigest ?? hash({ protocol, lockedThresholds: initialConfig });
  const thresholdGuard = new ThresholdLockGuard({ protocolDigest, lockedThresholds: initialConfig });
  const lockedPolicy = thresholdGuard.lockedThresholds.policy ?? thresholdGuard.lockedThresholds;
  const lockedStopping = thresholdGuard.lockedThresholds.stoppingCriteria ?? lockedPolicy;
  const sessionTimeoutMs = lockedStopping.sessionTimeoutMs ?? lockedPolicy.sessionTimeoutMs ?? policy.sessionTimeoutMs;
  const buildTimeoutMs = lockedStopping.buildTimeoutMs ?? lockedPolicy.buildTimeoutMs ?? policy.buildTimeoutMs;
  const taskTimeoutMs = lockedStopping.taskTimeoutMs ?? lockedPolicy.taskTimeoutMs ?? policy.taskTimeoutMs;
  const maxToolCalls = lockedStopping.maxToolCalls ?? lockedPolicy.maxToolCalls ?? policy.maxToolCalls;

  const assertCheckpoint = (checkpoint, workerMessage = null) => {
    const current = readCurrentConfig();
    thresholdGuard.assertUnchanged(current, { checkpoint });
    if (workerMessage && typeof workerMessage === 'object') {
      const proposed = mergeProposedOverride(current, workerMessage);
      if (proposed) thresholdGuard.assertUnchanged(proposed, { checkpoint: `${checkpoint}:worker_override` });
    }
  };

  const name='arkhe-eval-'+randomUUID();
  let args = null;
  let child;
  if (typeof options.spawnWorker === 'function') {
    child = options.spawnWorker({ name, image, snapshot, tasks });
  } else {
    args = sandboxArguments(image,name,snapshot,{id:'arkhe-agent'});
    args.splice(args.indexOf('run')+1,0,'--interactive');
    args.splice(args.indexOf('-c')+1,3,'cp -R /input/. /work/ && cargo build --locked --offline -p arkhe-agent --bin arkhe-eval-worker >&2 && exec /work/target/debug/arkhe-eval-worker');
    child = spawn('podman',args,{windowsHide:true,stdio:['pipe','pipe','pipe']});
  }
  let failure,waiting,queued=[],outputBytes=0,stderr='';
  const fail=error=>{failure??=error; if(waiting){const next=waiting;waiting=null;next.reject(failure);} child.kill();};
  child.on('error',()=>fail(Error('sandbox-start-failed')));
  child.on('exit',()=>{failure??=Error('worker-exited');if(waiting){const next=waiting;waiting=null;next.reject(failure);}});
  child.stdin.on('error',()=>fail(Error('worker-input-failed')));
  child.stdout.on('data',buffer=>{outputBytes+=buffer.length;if(outputBytes>1048576)fail(Error('worker-output-limit'));});
  child.stderr.on('data',buffer=>{stderr+=buffer.toString();if(Buffer.byteLength(stderr)>1048576)fail(Error('worker-build-output-limit'));});
  const lines=createInterface({input:child.stdout});
  lines.on('line',line=>{
    if(Buffer.byteLength(line)>65536)return fail(Error('worker-message-limit'));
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
  const sessionTimer=setTimeout(()=>fail(Error('session-timeout')),sessionTimeoutMs);
  const outcomes={}; let toolCalls=0;
  try {
    const readyMessage = JSON.parse(await read(buildTimeoutMs));
    if(readyMessage.ready!=='arkhe-eval-worker/v1')throw Error('invalid-worker-protocol');
    assertCheckpoint('round_start', readyMessage);
    for(const item of tasks) {
      assertCheckpoint(`task:${item.id}`);
      const deadline=Date.now()+taskTimeoutMs,observations=[],readKeys=new Set();let calculated=false;
      for(let call=0;call<=maxToolCalls;call++) {
        const id=item.id+':'+call;
        child.stdin.write(JSON.stringify({id,task:item.task,observations})+'\n');
        const remaining=deadline-Date.now(); if(remaining<=0)throw Error('task-timeout');
        const message=JSON.parse(await read(remaining));
        assertCheckpoint(`worker_response:${id}`, message);
        if(message.id!==id||!message.response||typeof message.response!=='object')throw Error('invalid-worker-response');
        const response=message.response;
        if(Object.hasOwn(response,'answer')||response.abstain) {outcomes[item.id]=correct(item,response)&&(item.domain!=='tools'||(readKeys.size===item.task.keys.length&&calculated));break;}
        if(call===maxToolCalls){outcomes[item.id]=false;break;}
        try {
          const result=toolResult(item,response);
          if(response.tool==='read')readKeys.add(response.key);
          if(response.tool==='calculate'&&readKeys.size===item.task.keys.length&&response.operation===item.task.operation&&JSON.stringify([...response.values].sort((a,b)=>a-b))===JSON.stringify(Object.values(item.vault).sort((a,b)=>a-b)))calculated=true;
          observations.push({tool:response.tool,result});toolCalls++;
        }
        catch {outcomes[item.id]=false;break;}
      }
    }
    assertCheckpoint('aggregation');
    return {
      outcomes,
      toolCalls,
      buildLogDigest:hash(stderr),
      protocolDigest:thresholdGuard.protocolDigest,
      thresholdLockDigest:thresholdGuard.thresholdsDigest,
    };
  } finally {
    clearTimeout(sessionTimer); lines.close(); child.stdin.end(); child.kill();
    if (typeof options.cleanupWorker === 'function') {
      await options.cleanupWorker({ name });
    } else if (args) {
      const engine=args.slice(0,args.indexOf('run'));
      await execute('podman',[...engine,'rm','-f',name],{windowsHide:true,timeout:15000,maxBuffer:65536});
    }
  }
}
