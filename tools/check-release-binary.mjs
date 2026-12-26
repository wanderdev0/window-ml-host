// check-release-binary.mjs — holds a built `wmlhost` to carrying nothing of the `test-provider` feature: its one
// credential provider is github, and neither the test provider's name nor its host is among its bytes.
//
//   node tools/check-release-binary.mjs <path to wmlhost>

import fs from "node:fs";
import { spawnHost } from "../clients/node/wmlhost-client.mjs";

const bin = process.argv[2];
if (!bin) {
  console.error("usage: node tools/check-release-binary.mjs <path to wmlhost>");
  process.exit(2);
}

const wrong = [];
const bytes = fs.readFileSync(bin).toString("latin1").toLowerCase();
// The same search must find a name every build holds, or finding nothing says nothing.
if (!bytes.includes("api.github.com")) wrong.push("its bytes do not hold api.github.com, so this search does not work");
for (const name of ["target.test", "wmltarget"]) {
  if (bytes.includes(name)) wrong.push(`its bytes hold ${name}`);
}

const host = spawnHost(bin);
try {
  const { credentials } = await host.client.hello();
  if (JSON.stringify(credentials) !== '["github"]') {
    wrong.push(`hello.credentials is ${JSON.stringify(credentials)}, not ["github"] (a Linux without bubblewrap or Landlock offers none)`);
  }
} finally {
  await host.close();
}

if (wrong.length) {
  console.error(`${bin}:\n${wrong.map((w) => `  ${w}`).join("\n")}`);
  process.exit(1);
}
console.log(`${bin}: github is its only credential provider, and it holds nothing of test-provider`);
