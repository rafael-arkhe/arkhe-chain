import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { sandboxArguments } from './development.mjs';
import { protocol, policy, normalizeEpisodeBudget, correct, toolResult, hash, ThresholdLockGuard } from './evaluation-core.mjs';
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
  const budget=normalizeEpisodeBudget(options.budget);
  const runtimePolicy = options.policy ?? policy;
  const runtimeStoppingCriteria = options.stoppingCriteria ?? {
    taskTimeoutMs: options.budget ? budget.episodeTimeoutMs : runtimePolicy.taskTimeoutMs,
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
  const episodeTimeoutMs = options.budget
    ? budget.episodeTimeoutMs
    : (lockedStopping.taskTimeoutMs ?? lockedPolicy.taskTimeoutMs ?? budget.episodeTimeoutMs);
  const maxToolCalls = lockedStopping.maxToolCalls ?? lockedPolicy.maxToolCalls ?? policy.maxToolCalls;

  const assertCheckpoint = (checkpoint, workerMessage = null) => {
    const current = readCurrentConfig();
    thresholdGuard.assertUnchanged(current, { checkpoint });
    if (workerMessage && typeof workerMessage === 'object') {
      const proposed = mergeProposedOverride(current, workerMessage);
      if (proposed) thresholdGuard.assertUnchanged(proposed, { checkpoint: `${checkpoint}:worker_override` });
    }
  };

  const spawnProcess=options.spawn??spawn;
  const runCleanup=options.execFile??execute;
  const buildArgs=options.sandboxArguments??sandboxArguments;
  const now=options.clock??(()=>performance.now());
  const name='arkhe-eval-'+randomUUID();
  let args = null;
  let child;
  if (typeof options.spawnWorker === 'function') {
    child = options.spawnWorker({ name, image, snapshot, tasks, budget });
  } else {
    args = applyContainerBudget(buildArgs(image,name,snapshot,{id:'arkhe-agent'}),budget);
    args.splice(args.indexOf('run')+1,0,'--interactive');
    args.splice(args.indexOf('-c')+1,3,'cp -R /input/. /work/ && cargo build --locked --offline -p arkhe-agent --bin arkhe-eval-worker >&2 && exec /work/target/debug/arkhe-eval-worker');
    child = spawnProcess('podman',args,{windowsHide:true,stdio:['pipe','pipe','pipe']});
  }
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
  const sessionTimer=setTimeout(()=>fail(Error('session-timeout')),sessionTimeoutMs);
  const outcomes={},episodeBudgets={}; let toolCalls=0;
  try {
    const readyMessage = JSON.parse(await read(buildTimeoutMs));
    if(readyMessage.ready!=='arkhe-eval-worker/v1')throw Error('invalid-worker-protocol');
    assertCheckpoint('round_start', readyMessage);
    for(const item of tasks) {
      assertCheckpoint(`task:${item.id}`);
      const episodeStart=now(),deadline=episodeStart+episodeTimeoutMs,observations=[],readKeys=new Set();let calculated=false;
      for(let call=0;call<=maxToolCalls;call++) {
        const id=item.id+':'+call;
        child.stdin.write(JSON.stringify({id,task:item.task,observations})+'\n');
        const remaining=deadline-now(); if(remaining<=0)throw Error('episode-budget-exceeded:episode-timeout');
        const message=JSON.parse(await read(remaining,'episode-budget-exceeded:episode-timeout'));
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
      const elapsedMs=Math.max(0,Math.round((now()-episodeStart)*1000)/1000);
      if(elapsedMs>episodeTimeoutMs)throw Error('episode-budget-exceeded:episode-timeout');
      episodeBudgets[item.id]=Object.freeze({budget,elapsedMs,withinBudget:true});
    }
    assertCheckpoint('aggregation');
    return {
      outcomes,
      toolCalls,
      buildLogDigest:hash(stderr),
      episodeBudgets,
      protocolDigest:thresholdGuard.protocolDigest,
      thresholdLockDigest:thresholdGuard.thresholdsDigest,
    };
  } finally {
    clearTimeout(sessionTimer); lines.close(); child.stdin.end(); child.kill();
    if (typeof options.cleanupWorker === 'function') {
      await options.cleanupWorker({ name });
    } else if (args) {
      const engine=args.slice(0,args.indexOf('run'));
      await runCleanup('podman',[...engine,'rm','-f',name],{windowsHide:true,timeout:15000,maxBuffer:budget.maxLineBytes});
    }
  }
}
