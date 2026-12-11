import { assert, assertStringIncludes } from "jsr:@std/assert@1";

const source = await Deno.readTextFile(new URL("./index.ts", import.meta.url));
const marker = "const html = ";
const start = source.indexOf(marker);
const end = source.indexOf(";\nDeno.serve", start);
assert(start >= 0 && end > start, "App HTML payload must exist");
const html = JSON.parse(source.slice(start + marker.length, end));

Deno.test("app exposes authentication and core workspace features", () => {
  for (const id of ["email", "password", "login", "signup", "workspaceSelect", "addAsset", "runScan", "runGateway", "addPolicy", "exportFindings"]) {
    assertStringIncludes(html, 'id="' + id + '"');
  }
});

Deno.test("app supports governance policy controls and workspace-scoped findings", () => {
  assertStringIncludes(html, "policyToggle");
  assertStringIncludes(html, 'scans!inner(workspace_id)');
  assertStringIncludes(html, "currentFindings");
});

Deno.test("browser module script is syntactically valid", () => {
  const match = html.match(/<script type="module">([\s\S]*?)<\/script>/);
  assert(match, "Module script must exist");
  const clientCode = match[1].replace(/^import .*;\s*/gm, "");
  new Function(clientCode);
});
