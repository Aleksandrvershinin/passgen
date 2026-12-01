const POOLS = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+",
};

async function sha256(bytes) {
  const hashBuf = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(hashBuf);
}

async function hmacSha256(secretBytes, dataBytes) {
  const key = await crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, dataBytes);
  return new Uint8Array(sigBuf);
}

function buildActivePools(options = {}) {
  const { lower = true, upper = true, digits = true, symbols = true } = options;

  const active = [];
  if (lower) active.push(POOLS.lower);
  if (upper) active.push(POOLS.upper);
  if (digits) active.push(POOLS.digits);
  if (symbols) active.push(POOLS.symbols);

  if (active.length === 0) {
    throw new Error("Выберите хотя бы один тип символов");
  }
  return active;
}

async function derivePassword(seed, options = {}) {
  const {
    secret = "",
    version = "",
    length = 16,
    lower = true,
    upper = true,
    digits = true,
    symbols = true,
  } = options;

  if (!Number.isInteger(length) || length < 1 || length > 64) {
    throw new Error("Длина должна быть от 1 до 64");
  }

  const activePools = buildActivePools({ lower, upper, digits, symbols });
  const alphabet = activePools.join("");

  // Если версия пустая, используем исходную строку без версии; иначе добавляем разделитель версии
  const normalizedSeed = version.trim() ? `${seed}\0v:${version.trim()}` : seed;

  const enc = new TextEncoder();
  const seedBytes = enc.encode(normalizedSeed);
  const secretBytes = enc.encode(secret);

  let block = secret
    ? await hmacSha256(secretBytes, seedBytes)
    : await sha256(seedBytes);

  const chunks = [];
  let totalBytes = 0;
  let counter = 0;

  while (totalBytes < length * 2) {
    const counterBytes = new Uint8Array(4);
    new DataView(counterBytes.buffer).setUint32(0, counter, false);

    const nextInput = new Uint8Array(
      block.length + counterBytes.length + seedBytes.length,
    );
    nextInput.set(block, 0);
    nextInput.set(counterBytes, block.length);
    nextInput.set(seedBytes, block.length + counterBytes.length);

    block = await sha256(nextInput);
    chunks.push(block);
    totalBytes += block.length;
    counter += 1;
  }

  const stream = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    stream.set(chunk, offset);
    offset += chunk.length;
  }

  const chars = [];
  const reqCount = Math.min(length, activePools.length);

  for (let i = 0; i < reqCount; i += 1) {
    const pool = activePools[i];
    chars.push(pool[stream[i] % pool.length]);
  }
  for (let i = chars.length; i < length; i += 1) {
    chars.push(alphabet[stream[i] % alphabet.length]);
  }
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = stream[(length + i) % stream.length] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join("");
}

const seedEl = document.getElementById("seed");
const secretEl = document.getElementById("secret");
const versionEl = document.getElementById("version");
const lengthEl = document.getElementById("length");
const useLowerEl = document.getElementById("useLower");
const useUpperEl = document.getElementById("useUpper");
const useDigitsEl = document.getElementById("useDigits");
const useSymbolsEl = document.getElementById("useSymbols");
const resultEl = document.getElementById("result");
const statusEl = document.getElementById("status");
const copyBtn = document.getElementById("copy");

async function runGenerate() {
  statusEl.textContent = "";
  const seed = seedEl.value;

  if (!seed) {
    resultEl.value = "";
    return;
  }

  try {
    resultEl.value = await derivePassword(seed, {
      secret: secretEl.value,
      version: versionEl.value,
      length: Number(lengthEl.value),
      lower: useLowerEl.checked,
      upper: useUpperEl.checked,
      digits: useDigitsEl.checked,
      symbols: useSymbolsEl.checked,
    });
  } catch (err) {
    resultEl.value = "";
    statusEl.textContent =
      err instanceof Error ? err.message : "Ошибка генерации";
  }
}

document.getElementById("generate").addEventListener("click", runGenerate);
seedEl.addEventListener("keydown", (e) => {
  if (e.key === "Enter") runGenerate();
});

copyBtn.addEventListener("click", async () => {
  if (!resultEl.value) return;
  await navigator.clipboard.writeText(resultEl.value);
  const prev = copyBtn.textContent;
  copyBtn.textContent = "Готово";
  setTimeout(() => {
    copyBtn.textContent = prev;
  }, 1200);
});
