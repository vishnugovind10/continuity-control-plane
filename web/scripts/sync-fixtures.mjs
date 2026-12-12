import { copyFile, mkdir, readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const webDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sourceDir = resolve(webDir, "..", "artifacts");
const targetDir = resolve(webDir, "public", "scenarios");
const write = process.argv.includes("--write");
const files = (await readdir(sourceDir))
  .filter((name) => name.endsWith(".json"))
  .sort();
const stale = [];

for (const name of files) {
  const source = await readFile(resolve(sourceDir, name));
  const targetPath = resolve(targetDir, name);
  let target;
  try {
    target = await readFile(targetPath);
  } catch {
    target = null;
  }
  if (!target || !source.equals(target)) {
    stale.push(name);
    if (write) {
      await mkdir(targetDir, { recursive: true });
      await copyFile(resolve(sourceDir, name), targetPath);
    }
  }
}

if (stale.length && !write) {
  console.error(
    `Scenario fixture copies are stale: ${stale.join(", ")}. Run npm run sync:fixtures.`,
  );
  process.exitCode = 1;
} else if (write) {
  console.log(`Updated ${stale.length} scenario fixture file(s).`);
} else {
  console.log(`All ${files.length} scenario fixture copies match artifacts/.`);
}
