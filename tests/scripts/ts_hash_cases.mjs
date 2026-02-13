import fs from "node:fs";
import { computeCanonHash } from "../../sdk/ts/dist/validator.js";

const input = JSON.parse(fs.readFileSync(0, "utf8"));
const output = {
  hashes: input.intents.map((intent) => computeCanonHash(intent))
};
process.stdout.write(JSON.stringify(output));
