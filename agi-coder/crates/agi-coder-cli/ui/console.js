const I18N_FALLBACK = {};
let I18N_MESSAGES = I18N_FALLBACK;

function t(key, fallback) {
  return I18N_MESSAGES[key] ?? fallback ?? key;
}

async function hydrateStaticI18n() {
  document.documentElement.lang = "pt-BR";
  try {
    const response = await fetch("./i18n.pt-br.json", { cache: "no-store" });
    if (response.ok) {
      const payload = await response.json();
      if (payload && payload.messages) {
        I18N_MESSAGES = payload.messages;
        for (const node of document.querySelectorAll("[data-i18n]")) {
          const key = node.getAttribute("data-i18n");
          if (key && I18N_MESSAGES[key]) {
            node.textContent = I18N_MESSAGES[key];
          }
        }
      }
    }
  } catch {
    // Mantém os textos estáticos em pt-BR já presentes no HTML.
  }
}

hydrateStaticI18n();

const MEASURED = [
  ["perception", "Percepção"],
  ["generation", "Geração"],
  ["attention", "Atenção"],
  ["learning", "Aprendizado"],
  ["memory", "Memória"],
  ["reasoning", "Raciocínio"],
  ["metacognition", "Metacognição"],
  ["executive_function", "Função executiva"],
  ["problem_solving", "Resolução de problemas"],
  ["social_cognition", "Cognição social"],
];

function badge(text, kind) {
  const node = document.createElement("span");
  node.className = `badge ${kind}`;
  node.textContent = text;
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function showError(node, message) {
  node.className = "alert";
  node.hidden = false;
  node.setAttribute("role", "alert");
  node.textContent = message;
}

function hideError(node) {
  node.hidden = true;
  node.textContent = "";
}

async function readJson(response) {
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || `Falha na requisição (${response.status})`);
  }
  return payload;
}

function labeledCell(tag, label, text) {
  const cell = document.createElement(tag);
  cell.dataset.label = label;
  cell.textContent = text;
  return cell;
}

function renderStatus(report) {
  document.getElementById("status-lead").textContent =
    "Catálogo compilado neste binário. Local significa implementado aqui. Pendente significa que este processo não consegue executá-lo.";
  document.title = `AGI - v${report.version}`;
  document.querySelector(".brand-name").textContent = document.title;
  document.getElementById("authority-value").textContent = report.authority ? "true" : "false";
  document.getElementById("runtime-value").textContent = report.runtime_verified ? "true" : "false";
  const facts = document.getElementById("status-facts");
  facts.hidden = false;
  clear(facts);
  for (const [name, value] of [
    ["Produto", report.product],
    ["Versão", report.version],
    ["Autoridade", report.authority ? "true" : "false"],
    ["Runtime verificado", report.runtime_verified ? "true" : "false"],
    ["Persistência", report.persistence],
  ]) {
    const wrap = document.createElement("div");
    const term = document.createElement("p");
    const detail = document.createElement("p");
    term.className = "fact-label";
    detail.className = "fact-value";
    term.textContent = name;
    detail.textContent = value;
    wrap.append(term, detail);
    facts.append(wrap);
  }
  const rows = document.getElementById("status-rows");
  clear(rows);
  for (const item of report.components) {
    const row = document.createElement("tr");
    const name = labeledCell("th", "Componente", item.name);
    name.scope = "row";
    const state = document.createElement("td");
    state.dataset.label = "Estado";
    const kind = item.state === "local" ? "local" : "pending";
    state.append(badge(item.state === "local" ? "Local" : "Pendente", kind));
    const limit = labeledCell("td", "Limitação", item.limitation);
    row.append(name, state, limit);
    rows.append(row);
  }
  const commands = document.getElementById("command-rows");
  clear(commands);
  for (const item of report.commands) {
    const row = document.createElement("tr");
    const name = labeledCell("th", "Comando", item.name);
    name.scope = "row";
    const surface = document.createElement("td");
    surface.dataset.label = "Superfície";
    const operator = item.surface === "operator";
    surface.append(badge(operator ? "Operador" : "Terminal", operator ? "operator" : "terminal"));
    row.append(
      name,
      surface,
      labeledCell("td", "Função", item.summary),
      labeledCell("td", "Restrição", item.constraint),
    );
    commands.append(row);
  }
}

function stageList(tasks) {
  const list = document.createElement("ol");
  list.className = "stages";
  const order = ["design", "implement", "test", "audit", "deploy"];
  const items = Object.values(tasks);
  items.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
  for (const task of items) {
    const line = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = task.id;
    const state = task.status === "verified" ? "pass" : task.status === "failed" ? "fail" : "pending";
    line.append(title, document.createTextNode(` — ${task.description}.`), badge(task.status, state));
    list.append(line);
  }
  return list;
}

function bindForm(form, output, path, render) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button");
    const goal = new FormData(form).get("goal");
    button.setAttribute("aria-busy", "true");
    button.disabled = true;
    clear(output);
    const waiting = document.createElement("p");
    waiting.textContent = "Aguardando este processo agi.exe.";
    output.append(waiting);
    try {
      const response = await fetch(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ goal }),
      });
      const payload = await readJson(response);
      clear(output);
      render(output, payload);
    } catch (error) {
      clear(output);
      const fail = document.createElement("p");
      fail.className = "alert";
      fail.setAttribute("role", "alert");
      fail.append(badge("FAIL", "fail"), document.createTextNode(` ${error.message}`));
      output.append(fail);
    } finally {
      button.removeAttribute("aria-busy");
      button.disabled = false;
    }
  });
}

bindForm(document.getElementById("plan-form"), document.getElementById("plan-result"), "/api/plan", (output, payload) => {
  const note = document.createElement("p");
  note.textContent = "Plano construído. Os estágios estão pendentes. Isto não é uma implementação nem um PASS.";
  output.append(note, stageList(payload.tasks));
  refreshSession().catch((error) => showError(document.getElementById("status-error"), error.message));
});

bindForm(document.getElementById("demo-form"), document.getElementById("demo-result"), "/api/demo", (output, payload) => {
  const verdict = document.createElement("p");
  verdict.append(
    badge("INCONCLUSIVE", "inconclusive"),
    document.createTextNode(` Implantação: ${payload.deployment_reason}`),
  );
  const meta = document.createElement("p");
  meta.textContent = `Modo ${payload.mode}. Registros ${payload.records}. Autoridade ${payload.authority}. Implantado ${payload.deployed}.`;
  const note = document.createElement("p");
  note.className = "hint";
  note.textContent = "O status verified do planejador significa que o estágio de demonstração terminou dentro deste processo. Não é uma verificação independente em produção.";
  output.append(verdict, meta, note, stageList(payload.plan.tasks));
  refreshSession().catch((error) => showError(document.getElementById("status-error"), error.message));
});

document.getElementById("bitflip").addEventListener("click", async () => {
  const output = document.getElementById("bitflip-result");
  const button = document.getElementById("bitflip");
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  clear(output);
  try {
    const payload = await readJson(await fetch("/api/bitflip", { method: "POST" }));
    const line = document.createElement("p");
    line.append(badge("FAIL", "fail"), document.createTextNode(` ${payload.reason}`));
    const digests = document.createElement("p");
    digests.className = "hint";
    digests.textContent = `BLAKE3 ${payload.original} -> ${payload.flipped}. Assinatura verificada: ${payload.signature_checked}.`;
    output.append(line, digests);
    refreshSession().catch(() => {});
  } catch (error) {
    const fail = document.createElement("p");
    fail.className = "alert";
    fail.setAttribute("role", "alert");
    fail.textContent = error.message;
    output.append(fail);
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
});

document.getElementById("bundle-form").addEventListener("submit", (event) => event.preventDefault());
document.getElementById("bundle-file").addEventListener("change", async () => {
  const note = document.getElementById("bundle-note");
  const file = document.getElementById("bundle-file").files[0];
  if (!file) {
    note.textContent = "Nenhum pacote selecionado.";
    return;
  }
  try {
    const payload = JSON.parse(await file.text());
    const body = await readJson(await fetch("/api/bundle", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }));
    note.textContent = `${body.verdict.toUpperCase()} ${body.reason}`;
    renderSession(body.session);
  } catch (error) {
    note.textContent = error.message;
  }
});

function paintBadge(text) {
  const kind = text === "pass" ? "pass" : text === "fail" || text === "contested" ? "fail" : "pending";
  return badge(text.toUpperCase(), kind);
}

function nextStep(session) {
  if (session.correction_available) {
    return "Uma ação com falha ainda está no log. Registre uma correção ou a avaliação permanecerá contestada.";
  }
  const gridPassed = session.actions.some((action) => action.kind === "grid" && action.verdict === "pass");
  if (!gridPassed) return "Próximo passo: execute uma verificação de grade. Nada mais nesta página pode posicionar L1.";
  if (!session.separation || !session.separation.pass) {
    return "Próximo passo: verifique se o proponente e o avaliador são distintos.";
  }
  if (!session.receipt.valid) return "Próximo passo: emita um recibo do processo.";
  const bundlePassed = session.actions.some((action) => action.kind === "bundle" && action.verdict === "pass");
  if (!bundlePassed) return "Próximo passo: importe um pacote assinado por uma chave diferente.";
  return "As verificações registradas neste processo foram aprovadas. Isto não certifica AGI.";
}

function renderSession(session) {
  const faculties = document.getElementById("faculties");
  clear(faculties);
  for (const [key, label] of MEASURED) {
    const item = document.createElement("li");
    item.append(document.createTextNode(`${label} `), paintBadge(session.faculties[key]));
    faculties.append(item);
  }
  const placed = session.ladder === "L1";
  document.getElementById("ladder-line").textContent = placed
    ? "L1 posicionado por uma verificação de grade neste processo. L2 a L7 não estão disponíveis aqui."
    : "L1 não está posicionado. L2 a L7 não estão disponíveis aqui.";
  const summary = document.getElementById("grid-summary");
  const grid = document.getElementById("arc-grid");
  clear(grid);
  const width = session.grid[0] ? session.grid[0].length : 0;
  if (width === 0) {
    grid.hidden = true;
    summary.hidden = false;
    summary.textContent = "Nenhuma verificação de grade neste processo ainda.";
  } else {
    summary.hidden = true;
    grid.hidden = false;
    grid.style.gridTemplateColumns = `repeat(${width}, minmax(1.75rem, auto))`;
    for (const row of session.grid) {
      for (const cell of row) {
        const span = document.createElement("span");
        span.textContent = String(cell);
        grid.append(span);
      }
    }
  }
  const trace = document.getElementById("arc-trace");
  clear(trace);
  for (const line of session.trace) {
    const item = document.createElement("li");
    item.textContent = line;
    trace.append(item);
  }
  const last = session.horizons_ms.at(-1);
  document.getElementById("efficiency").textContent = [
    session.efficiency ? `Eficiência de aprendizado 1/(cost+tokens) = ${session.efficiency}. As entradas foram fornecidas com a tarefa.` : "",
    last === undefined ? "" : `A última verificação levou ${last} ms neste processo.`,
  ].filter(Boolean).join(" ");
  const separation = session.separation;
  document.getElementById("proposer-state").textContent = separation ? separation.reason : "";
  document.getElementById("evaluator-state").textContent = separation
    ? `Separação ${separation.pass ? "aprovada" : "reprovada"}.`
    : "";
  document.getElementById("separation-note").textContent = separation ? "" : "Nenhuma verificação de separação foi executada.";
  document.getElementById("correct").hidden = !session.correction_available;
  const rows = document.getElementById("action-rows");
  clear(rows);
  if (session.actions.length === 0) {
    const row = document.createElement("tr");
    const cell = labeledCell("td", "Log", "Nenhuma ação registrada.");
    cell.colSpan = 4;
    row.append(cell);
    rows.append(row);
  }
  for (const action of session.actions) {
    const row = document.createElement("tr");
    row.append(
      labeledCell("td", "Índice", String(action.index)),
      labeledCell("td", "Tipo", action.kind),
      labeledCell("td", "Veredito", action.verdict),
      labeledCell("td", "Corrige", action.corrects == null ? "" : String(action.corrects)),
    );
    rows.append(row);
  }
  document.getElementById("mmr-root").textContent = session.leaves ? session.root : "nenhuma";
  const proof = document.getElementById("mmr-proof");
  proof.hidden = !session.proof;
  proof.textContent = session.proof ? JSON.stringify(session.proof, null, 2) : "";
  const fields = document.getElementById("receipt-fields");
  clear(fields);
  const receiptFields = session.receipt.fields;
  document.getElementById("receipt-summary").textContent = receiptFields
    ? `O recibo tem 174 bytes. Assinatura ${session.receipt.valid ? "verificada" : "não verificada"}. Algoritmo ${session.algorithm}.`
    : "Nenhum recibo emitido.";
  document.getElementById("copy-receipt").hidden = !session.receipt.hex;
  document.getElementById("receipt-raw").hidden = !receiptFields;
  if (receiptFields) {
    for (const [name, value] of Object.entries(receiptFields)) {
      const wrap = document.createElement("div");
      const term = document.createElement("dt");
      const detail = document.createElement("dd");
      term.textContent = name;
      detail.textContent = String(value);
      wrap.append(term, detail);
      fields.append(wrap);
    }
  }
  const verdict = document.getElementById("assessment-verdict");
  clear(verdict);
  verdict.append(
    paintBadge(session.assessment),
    document.createTextNode(session.assessment === "pass"
      ? " As verificações neste processo foram aprovadas. Isto não certifica AGI."
      : " declares_agi é false."),
  );
  document.getElementById("next-step").textContent = nextStep(session);
  const recorded = [...session.actions].reverse().find((action) => action.kind === "bundle");
  const bundleState = document.getElementById("bundle-state");
  if (!recorded) {
    bundleState.textContent = "Nenhuma verificação de pacote registrada.";
  } else if (recorded.verdict === "pass") {
    bundleState.textContent = "Última verificação de pacote aprovada. declares_agi é false.";
  } else if (!session.receipt.valid) {
    bundleState.textContent = `Última verificação de pacote: ${recorded.verdict}. O recibo do processo não verifica. declares_agi é false.`;
  } else {
    bundleState.textContent = `Última verificação de pacote: ${recorded.verdict}. declares_agi é false.`;
  }
  const faculty = session.last_check;
  document.getElementById("faculty-result").textContent = faculty
    ? `${faculty.kind}: ${faculty.verdict.toUpperCase()}. ${faculty.reason}`
    : "Nenhuma verificação de faculdade foi executada.";
  paintArc3(session.arc3);
}

function paintArc3(arc3) {
  const status = document.getElementById("arc3-status");
  const grid = document.getElementById("arc3-grid");
  clear(grid);
  if (!arc3) {
    grid.hidden = true;
    status.textContent = "Nenhum quadro interativo ainda.";
    return;
  }
  grid.hidden = false;
  grid.style.gridTemplateColumns = `repeat(${arc3.frame[0].length}, 0.85rem)`;
  for (const row of arc3.frame) {
    for (const cell of row) {
      const span = document.createElement("span");
      span.dataset.c = String(cell);
      grid.append(span);
    }
  }
  const walls = arc3.walls ? `${arc3.walls} paredes. ` : "";
  const ratio = arc3.ratio ? ` Nível concluído em ${arc3.ratio} frente ao menor caminho conhecido.` : "";
  const next = arc3.won && arc3.level < arc3.levels ? " A próxima ação abre o próximo nível." : "";
  status.textContent = `Nível ${arc3.level} de ${arc3.levels}. ${walls}${arc3.actions} ações.${ratio}${next} ${arc3.won ? "Nível encerrado." : "Nível aberto."} Sem pontuação RHAE. declares_agi false.`;
}

async function postJson(path, payload) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  return readJson(response);
}

function bindFaculty(formId, fieldId, errorId, path) {
  document.getElementById(formId).addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.target.querySelector("button");
    const error = document.getElementById(errorId);
    button.disabled = true;
    hideError(error);
    try {
      const payload = JSON.parse(document.getElementById(fieldId).value);
      renderSession(await postJson(path, payload));
    } catch (caught) {
      showError(error, caught.message);
    } finally {
      button.disabled = false;
    }
  });
}

bindFaculty("perception-form", "perception-file", "perception-error", "/api/perception");
bindFaculty("attention-form", "attention-file", "attention-error", "/api/attention");
bindFaculty("learning-form", "learning-file", "learning-error", "/api/learning");
bindFaculty("memory-form", "memory-file", "memory-error", "/api/memory");
bindFaculty("reasoning-form", "reasoning-file", "reasoning-error", "/api/reasoning");
bindFaculty("problem-form", "problem-file", "problem-error", "/api/problem");
bindFaculty("generation-form", "generation-file", "generation-error", "/api/generation");
bindFaculty("executive-form", "executive-file", "executive-error", "/api/executive");
bindFaculty("social-form", "social-file", "social-error", "/api/social");
bindFaculty("metacognition-form", "metacognition-file", "metacognition-error", "/api/metacognition");

for (const button of document.querySelectorAll("[data-arc3]")) {
  button.addEventListener("click", async () => {
    const error = document.getElementById("arc3-error");
    hideError(error);
    button.disabled = true;
    try {
      renderSession(await postJson("/api/arc3", { action: button.dataset.arc3 }));
    } catch (caught) {
      showError(error, caught.message);
    } finally {
      button.disabled = false;
    }
  });
}

document.getElementById("arc3-click").addEventListener("submit", async (event) => {
  event.preventDefault();
  const error = document.getElementById("arc3-error");
  const button = event.target.querySelector("button");
  hideError(error);
  button.disabled = true;
  try {
    renderSession(await postJson("/api/arc3", {
      action: "click",
      x: Number(document.getElementById("arc3-x").value),
      y: Number(document.getElementById("arc3-y").value),
    }));
  } catch (caught) {
    showError(error, caught.message);
  } finally {
    button.disabled = false;
  }
});

document.getElementById("arc-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  const error = document.getElementById("grid-error");
  button.disabled = true;
  hideError(error);
  try {
    renderSession(await postJson("/api/grid", JSON.parse(document.getElementById("arc-task").value)));
  } catch (caught) {
    showError(error, caught.message);
  } finally {
    button.disabled = false;
  }
});

document.getElementById("grid-handoff").addEventListener("click", async () => {
  const button = document.getElementById("grid-handoff");
  const error = document.getElementById("grid-error");
  const note = document.getElementById("handoff-note");
  button.disabled = true;
  hideError(error);
  note.textContent = "";
  try {
    const payload = await postJson("/api/handoff", JSON.parse(document.getElementById("arc-task").value));
    renderSession(payload.session);
    const task = JSON.parse(document.getElementById("arc-task").value);
    const search = { train: task.train, test_input: task.test_input, test_output: task.test_output };
    document.getElementById("generation-file").value = JSON.stringify(search);
    document.getElementById("learning-file").value = JSON.stringify(search);
    document.getElementById("reasoning-file").value = JSON.stringify({
      program: task.program,
      premise: task.test_input,
      conclusion: task.test_output,
    });
    document.getElementById("perception-file").value = JSON.stringify(payload.prepared.perception);
    document.getElementById("attention-file").value = JSON.stringify(payload.prepared.attention);
    document.getElementById("memory-file").value = JSON.stringify(payload.prepared.memory);
    document.getElementById("problem-file").value = JSON.stringify(payload.prepared.problem);
    const ran = payload.ran.map((item) => `${item.check} ${item.verdict}`).join(", ");
    note.textContent = `${ran}. ${payload.reason} declares_agi false.`;
  } catch (caught) {
    showError(error, caught.message);
  } finally {
    button.disabled = false;
  }
});

document.getElementById("separation-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.target));
  try {
    renderSession(await postJson("/api/separation", data));
  } catch (error) {
    document.getElementById("separation-note").textContent = error.message;
  }
});

document.getElementById("link-parties").addEventListener("click", async () => {
  const form = document.getElementById("separation-form");
  const note = document.getElementById("separation-note");
  const button = document.getElementById("link-parties");
  button.disabled = true;
  try {
    const payload = await postJson("/api/link", Object.fromEntries(new FormData(form)));
    renderSession(payload.session);
    note.textContent = `${payload.reason} declares_agi false.`;
  } catch (error) {
    note.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

document.getElementById("correct").addEventListener("click", async () => {
  try {
    renderSession(await readJson(await fetch("/api/correction", { method: "POST" })));
  } catch (error) {
    document.getElementById("separation-note").textContent = error.message;
  }
});

document.getElementById("issue-receipt").addEventListener("click", async () => {
  const note = document.getElementById("receipt-note");
  hideError(note);
  try {
    renderSession(await readJson(await fetch("/api/receipt", { method: "POST" })));
  } catch (error) {
    showError(note, error.message);
  }
});

document.getElementById("bundle-draft").addEventListener("click", async () => {
  const note = document.getElementById("bundle-note");
  const button = document.getElementById("bundle-draft");
  button.disabled = true;
  try {
    const draft = await readJson(await fetch("/api/bundle-draft", { method: "POST" }));
    document.getElementById("bundle-draft-json").value = JSON.stringify(draft, null, 2);
    note.className = "hint";
    note.textContent = `${draft.reason} declares_agi false.`;
  } catch (error) {
    note.className = "empty";
    note.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

document.getElementById("bundle-verify").addEventListener("click", async () => {
  const note = document.getElementById("bundle-note");
  const button = document.getElementById("bundle-verify");
  const publicKey = document.getElementById("evaluator-public").value.trim();
  const signature = document.getElementById("evaluator-signature").value.trim();
  button.disabled = true;
  try {
    if (!publicKey || !signature) {
      throw new Error("Cole a chave pública e a assinatura do avaliador. Esta página não recebe a semente.");
    }
    const raw = document.getElementById("bundle-draft-json").value;
    if (!raw) throw new Error("Prepare o pacote independente antes de colar uma assinatura.");
    const draft = JSON.parse(raw);
    draft.public_key_hex = publicKey;
    draft.signature_hex = signature;
    const body = await readJson(await fetch("/api/bundle", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(draft),
    }));
    note.className = "hint";
    note.textContent = `${body.verdict.toUpperCase()} ${body.reason} declares_agi false.`;
    renderSession(body.session);
  } catch (error) {
    note.className = "empty";
    note.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

document.getElementById("copy-receipt").addEventListener("click", async () => {
  const note = document.getElementById("receipt-note");
  try {
    const session = await readJson(await fetch("/api/session"));
    if (!session.receipt.hex) throw new Error("Nenhum recibo emitido.");
    await navigator.clipboard.writeText(session.receipt.hex);
    note.className = "hint";
    note.hidden = false;
    note.removeAttribute("role");
    note.textContent = "Hex do recibo copiado.";
  } catch (error) {
    showError(note, error.message);
  }
});

async function refreshSession() {
  renderSession(await readJson(await fetch("/api/session")));
}

fetch("/api/status")
  .then(readJson)
  .then(renderStatus)
  .then(refreshSession)
  .catch((error) => {
    showError(document.getElementById("status-error"), error.message);
    showError(document.getElementById("command-error"), error.message);
  });
