import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { sandboxArguments } from './development.mjs';
import {
  protocol,
  policy,
  normalizeEpisodeBudget,
  correct,
  toolResult,
  hash,
  episodeBudgetPolicy,
  parseContainerMemoryBytes,
  buildEpisodeBudgetReport,
  ThresholdLockGuard,
} from './evaluation-core.mjs';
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
  const resourceBudget=normalizeEpisodeBudget(options.budget);
  const reportBudget={
    ...episodeBudgetPolicy,
    taskTimeoutMs:options.budget?.taskTimeoutMs??resourceBudget.episodeTimeoutMs,
    maxOutputBytes:options.budget?.maxOutputBytes??resourceBudget.maxStdoutBytes,
    maxStderrBytes:options.budget?.maxStderrBytes??resourceBudget.maxStdoutBytes,
    maxLineBytes:options.budget?.maxLineBytes??resourceBudget.maxLineBytes,
    maxMemoryBytes:options.budget?.maxMemoryBytes??(resourceBudget.maxMemoryMb*1024*1024),
    ...(options.budget||{}),
  };
  const runtimePolicy = options.policy ?? policy;
  const runtimeStoppingCriteria = options.stoppingCriteria ?? {
    taskTimeoutMs: options.budget ? resourceBudget.episodeTimeoutMs : runtimePolicy.taskTimeoutMs,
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
    ? resourceBudget.episodeTimeoutMs
    : (lockedStopping.taskTimeoutMs ?? lockedPolicy.taskTimeoutMs ?? resourceBudget.episodeTimeoutMs);
  const maxToolCalls = lockedStopping.maxToolCalls ?? lockedPolicy.maxToolCalls ?? policy.maxToolCalls;

  const assertCheckpoint = (checkpoint, workerMessage = null) => {
    const current = readCurrentConfig();
    thresholdGuard.assertUnchanged(current, { checkpoint });
    if (workerMessage && typeof workerMessage === 'object') {
      const proposed = mergeProposedOverride(current, workerMessage);
      if (proposed) thresholdGuard.assertUnchanged(proposed, { checkpoint: `${checkpoint}:worker_override` });
    }
  };

  const clock=typeof options.now==='function'
    ? options.now
    : typeof options.clock==='function'
      ? options.clock
      : ()=>performance.now();
  const spawnProcess=options.spawnProcess??options.spawn??spawn;
  const execCommand=options.execCommand??options.execFile??execute;
  const buildArgs=options.buildArgs??options.sandboxArguments??sandboxArguments;
  const name='arkhe-eval-'+randomUUID();
  let args = null;
  let child;
  if (typeof options.spawnWorker === 'function') {
    child = options.spawnWorker({ name, image, snapshot, tasks, budget: resourceBudget });
  } else {
    args = applyContainerBudget(buildArgs(image,name,snapshot,{id:'arkhe-agent'}),resourceBudget);
    args.splice(args.indexOf('run')+1,0,'--interactive');
    args.splice(args.indexOf('-c')+1,3,'cp -R /input/. /work/ && cargo build --locked --offline -p arkhe-agent --bin arkhe-eval-worker >&2 && exec /work/target/debug/arkhe-eval-worker');
    child = spawnProcess('podman',args,{windowsHide:true,stdio:['pipe','pipe','pipe']});
  }
  let failure,waiting,queued=[],outputBytes=0,stderrBytes=0,maxLineBytesObserved=0,stderr='';
  const fail=error=>{failure??=error; if(waiting){const next=waiting;waiting=null;next.reject(failure);} child.kill();};
  child.on('error',()=>fail(Error('sandbox-start-failed')));
  child.on('exit',()=>{failure??=Error('worker-exited');if(waiting){const next=waiting;waiting=null;next.reject(failure);}});
  child.stdin.on('error',()=>fail(Error('worker-input-failed')));
  child.stdout.on('data',buffer=>{outputBytes+=buffer.length;if(outputBytes>resourceBudget.maxStdoutBytes)fail(Error('episode-budget-exceeded:worker-output-limit'));});
  child.stderr.on('data',buffer=>{stderrBytes+=buffer.length;if(stderrBytes>resourceBudget.maxStdoutBytes)fail(Error('episode-budget-exceeded:worker-build-output-limit'));else stderr+=buffer.toString();});
  const lines=createInterface({input:child.stdout});
  lines.on('line',line=>{
    const lineBytes=Buffer.byteLength(line);
    if(lineBytes>maxLineBytesObserved)maxLineBytesObserved=lineBytes;
    if(lineBytes>resourceBudget.maxLineBytes)return fail(Error('episode-budget-exceeded:worker-message-limit'));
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
  const outcomes={},episodeBudgets={},taskMeasurements=[]; let toolCalls=0;
  const engine=args?args.slice(0,args.indexOf('run')):[];
  try {
    const readyMessage = JSON.parse(await read(buildTimeoutMs));
    if(readyMessage.ready!=='arkhe-eval-worker/v1')throw Error('invalid-worker-protocol');
    assertCheckpoint('round_start', readyMessage);
    const episodeStartedAt=clock();
    for(const item of tasks) {
      assertCheckpoint(`task:${item.id}`);
      const taskStartedAt=clock(),deadline=taskStartedAt+episodeTimeoutMs,observations=[],readKeys=new Set();let calculated=false,taskToolCalls=0;
      for(let call=0;call<=maxToolCalls;call++) {
        const id=item.id+':'+call;
        child.stdin.write(JSON.stringify({id,task:item.task,observations})+'\n');
        const remaining=deadline-clock(); if(remaining<=0)throw Error('episode-budget-exceeded:episode-timeout');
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
          observations.push({tool:response.tool,result});toolCalls++;taskToolCalls++;
        }
        catch {outcomes[item.id]=false;break;}
      }
      const taskDurationMs=Math.max(0,clock()-taskStartedAt);
      const elapsedMs=Math.round(taskDurationMs*1000)/1000;
      if(elapsedMs>episodeTimeoutMs)throw Error('episode-budget-exceeded:episode-timeout');
      episodeBudgets[item.id]=Object.freeze({budget:resourceBudget,elapsedMs,withinBudget:true});
      taskMeasurements.push({taskId:item.id,durationMs:taskDurationMs,toolCalls:taskToolCalls});
    }
    assertCheckpoint('aggregation');
    const episodeDurationMs=Math.max(0,clock()-episodeStartedAt);
    const memory=(args||typeof options.readContainerMemory==='function')
      ? await sampleContainerMemory(name,engine,execCommand,options.readContainerMemory)
      : {usageBytes:null,source:'unavailable'};
    const episodeBudgetReport=buildEpisodeBudgetReport({
      budget:reportBudget,
      episodeDurationMs,
      taskMeasurements,
      outputBytes,
      stderrBytes,
      maxLineBytesObserved,
      memoryUsageBytes:memory.usageBytes,
      memorySource:memory.source,
    });
    return {
      outcomes,
      toolCalls,
      buildLogDigest:hash(stderr),
      episodeBudgets,
      episodeBudgetReport,
      protocolDigest:thresholdGuard.protocolDigest,
      thresholdLockDigest:thresholdGuard.thresholdsDigest,
    };
  } finally {
    clearTimeout(sessionTimer); lines.close(); child.stdin.end(); child.kill();
    if (typeof options.cleanupWorker === 'function') {
      await options.cleanupWorker({ name });
    } else if (args) {
      await execCommand('podman',[...engine,'rm','-f',name],{windowsHide:true,timeout:15000,maxBuffer:resourceBudget.maxLineBytes});
    }
  }
}
