import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const stateDir = resolve(rootDir, "local", "real-smoke", "state");
mkdirSync(stateDir, { recursive: true });
console.log(JSON.stringify({ initialized: true, stateDir }));
