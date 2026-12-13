import { readFileSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";

writeFileSync("index.js", stripTypeScriptTypes(readFileSync("index.ts", "utf8")));
