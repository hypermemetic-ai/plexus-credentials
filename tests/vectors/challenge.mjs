// The passkey challenge in Web Crypto, checked against the vectors the Rust
// test checks too (challenge.json beside this file).
//
//   node tests/vectors/challenge.mjs           check every vector; exit 1 on a mismatch
//   node tests/vectors/challenge.mjs --write   (re)write challenge.json from the cases below
//
// `challenge` is standalone and dependency-free: a page copies it as it is.

/**
 * challenge = SHA-256( "plexus-passkey/1" || 0x00 || u16_be(len(purpose)) || purpose
 *                      || u32_be(len(statement)) || statement )
 *
 * @param {string} purpose      one of "sign-in", "machine-pair", "machine-join"
 * @param {Uint8Array} statement bytes the purpose defines
 * @returns {Promise<Uint8Array>} the 32 bytes given to the authenticator as `challenge`
 */
export async function challenge(purpose, statement) {
  const encoder = new TextEncoder();
  const label = encoder.encode("plexus-passkey/1");
  const name = encoder.encode(purpose);
  if (name.length > 0xffff) throw new RangeError("a purpose is at most 65,535 bytes");
  if (statement.length > 0xffffffff) throw new RangeError("a statement is at most 4 GiB");
  const bytes = new Uint8Array(label.length + 1 + 2 + name.length + 4 + statement.length);
  const view = new DataView(bytes.buffer);
  let at = 0;
  bytes.set(label, at); at += label.length;
  bytes[at] = 0x00; at += 1;
  view.setUint16(at, name.length, false); at += 2;
  bytes.set(name, at); at += name.length;
  view.setUint32(at, statement.length, false); at += 4;
  bytes.set(statement, at);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (text) => new Uint8Array(text.match(/../g)?.map((h) => parseInt(h, 16)) ?? []);

const counting = Uint8Array.from({ length: 32 }, (_, i) => i);
const CASES = [
  { purpose: "sign-in", statement: new Uint8Array() },
  { purpose: "machine-pair", statement: new TextEncoder().encode("abc") },
  { purpose: "machine-join", statement: counting },
  { purpose: "sign-in", statement: counting },
  { purpose: "machine-join", statement: Uint8Array.from({ length: 300 }, (_, i) => i % 256) },
];

async function main() {
  const { readFile, writeFile } = await import("node:fs/promises");
  const file = new URL("./challenge.json", import.meta.url);
  if (process.argv.includes("--write")) {
    const vectors = [];
    for (const { purpose, statement } of CASES) {
      vectors.push({ purpose, statement: hex(statement), challenge: hex(await challenge(purpose, statement)) });
    }
    await writeFile(file, JSON.stringify(vectors, null, 2) + "\n");
  }
  const vectors = JSON.parse(await readFile(file, "utf8"));
  let failed = 0;
  for (const v of vectors) {
    const got = hex(await challenge(v.purpose, unhex(v.statement)));
    const ok = got === v.challenge;
    failed += ok ? 0 : 1;
    console.log(`${ok ? "ok  " : "FAIL"} ${v.purpose} ${v.statement.length / 2} bytes ${got}`);
  }
  console.log(`${vectors.length - failed} ok, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

// Run as a script, not when imported.
if (globalThis.process?.argv?.[1]) {
  const { pathToFileURL } = await import("node:url");
  const { realpathSync } = await import("node:fs");
  if (import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) await main();
}
