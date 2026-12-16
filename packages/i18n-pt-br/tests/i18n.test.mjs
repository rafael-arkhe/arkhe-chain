import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_HTML_LANG,
  DEFAULT_LOCALE,
  GLOSSARY,
  I18N_DOMAINS,
  createTranslator,
  documentLanguage,
  extractPlaceholders,
  findPtPtViolations,
  interpolate,
  resolveLocale,
} from "../dist/index.js";
import { createReactI18n } from "../dist/react.js";
import { createAngularI18n } from "../dist/angular.js";
import { createStaticTranslator } from "../dist/static.js";

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("resolveLocale usa pt-br por padrão e respeita cadeia BCP-47", () => {
  const available = new Set(["pt-br", "pt", "en", "de", "zh", "zh-hant", "zh-tw"]);
  assert.equal(DEFAULT_LOCALE, "pt-br");
  assert.equal(DEFAULT_HTML_LANG, "pt-BR");
  assert.equal(resolveLocale(undefined, available), "pt-br");
  assert.equal(resolveLocale("", available), "pt-br");
  assert.equal(resolveLocale("xx-YY", available), "pt-br");
  assert.equal(resolveLocale("pt-BR", available), "pt-br");
  assert.equal(resolveLocale("pt-PT", available), "pt");
  assert.equal(resolveLocale("de-AT", available), "de");
  assert.equal(resolveLocale("zh-Hant-TW", available), "zh-hant");
});

test("documentLanguage normaliza BCP-47 corretamente", () => {
  assert.equal(documentLanguage("pt-br"), "pt-BR");
  assert.equal(documentLanguage("zh-hant"), "zh-Hant");
  assert.equal(documentLanguage("en"), "en");
});

test("interpolate substitui {nome} e preserva placeholders desconhecidos", () => {
  assert.equal(interpolate("Olá, {nome} ({count})", { nome: "Arkhe", count: 3 }), "Olá, Arkhe (3)");
  assert.equal(interpolate("Valor: {faltando}", {}), "Valor: {faltando}");
  assert.deepEqual(extractPlaceholders("{b} e {a}"), ["a", "b"]);
});

test("findPtPtViolations detecta termos pt-PT proibidos e aceita pt-BR canônico", () => {
  assert.equal(GLOSSARY.file.canonical, "arquivo");
  assert.equal(GLOSSARY.artifact.canonical, "artefato");
  const bad = findPtPtViolations({
    a: "Cada ficheiro deve ter 256 KiB.",
    b: "Verifique o artefacto no ecrã do utilizador.",
  });
  assert.ok(bad.length >= 4);
  const good = findPtPtViolations({
    a: "Cada arquivo deve ter 256 KiB.",
    b: "Verifique o artefato na tela do usuário.",
  });
  assert.deepEqual(good, []);
});

test("adaptadores React, Angular e estático funcionam sem dependências externas", () => {
  const sample = { greeting: "Olá, {name}!" };
  const reactI18n = createReactI18n(sample);
  assert.equal(reactI18n.useTranslations().t("greeting", { name: "Aegis" }), "Olá, Aegis!");

  const ngI18n = createAngularI18n(sample);
  assert.equal(ngI18n.translate("greeting", { name: "Preflight" }), "Olá, Preflight!");

  const staticBundle = JSON.parse(
    readFileSync(join(PKG_DIR, "dist", "static", "agi-coder.pt-br.json"), "utf8"),
  );
  const staticT = createStaticTranslator(staticBundle);
  assert.equal(staticT.htmlLang, "pt-BR");
  assert.ok(Object.keys(staticBundle.messages).length > 0);
});

test("todos os 7 domínios estão presentes, não vazios e sem regressões pt-PT", () => {
  for (const domain of I18N_DOMAINS) {
    const catalog = JSON.parse(
      readFileSync(join(PKG_DIR, "dist", "catalogs", `${domain}.pt-br.json`), "utf8"),
    );
    const translator = createTranslator(catalog);
    assert.equal(translator.locale, "pt-br");
    assert.ok(Object.keys(catalog).length > 0, `domínio ${domain} não pode estar vazio`);
    assert.deepEqual(findPtPtViolations(catalog), [], `domínio ${domain} contém pt-PT`);
  }
});

test("catálogo site.pt-br.json define todos os 6 rótulos gates.status.* sem regressões pt-PT", () => {
  const siteCatalog = JSON.parse(
    readFileSync(join(PKG_DIR, "dist", "catalogs", "site.pt-br.json"), "utf8"),
  );
  const expectedStatuses = {
    "gates.status.verified": "Verificado",
    "gates.status.logged": "Registrado",
    "gates.status.partial": "Parcial",
    "gates.status.pending": "Pendente",
    "gates.status.open": "Em aberto",
    "gates.status.scaffold": "Estrutura inicial",
  };
  for (const [key, expected] of Object.entries(expectedStatuses)) {
    assert.equal(siteCatalog[key], expected, `chave ${key} ausente ou divergente em site.pt-br.json`);
  }
  assert.deepEqual(findPtPtViolations(siteCatalog), []);
});
