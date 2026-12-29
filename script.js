"use strict";
const CHARSETS = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  numbers: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.?"
};

const SIMILAR = "0O1l";
const WORDS = [
  "apple", "tiger", "river", "cloud", "mango",
  "garden", "planet", "ocean", "silver", "forest",
  "orange", "flower", "castle", "rocket", "coffee",
  "pencil", "window", "sunset", "purple", "rabbit",
  "camera", "winter", "summer", "bridge", "dragon",
  "butter", "marble", "thunder", "yellow", "island",
  "candle", "breeze", "sunrise", "panda", "mountain",
  "cookie", "rainbow", "shadow", "falcon", "diamond",
  "banana", "meadow", "comet", "coral", "harbor",
  "planet", "music", "velvet", "maple", "pebble"
];


const COMMON_PASSWORDS = [
  "password", "password123", "123456", "12345678",
  "qwerty", "qwertyuiop", "admin", "welcome",
  "letmein", "iloveyou", "abc123", "monkey",
  "dragon", "football", "sunshine", "master",
  "login", "passw0rd", "p@ssword", "p@ssw0rd",
  "password1", "admin123", "111111", "000000"
];

 
const $ = (id) => document.getElementById(id);

const lengthInput = $("length");
const lengthValue = $("lengthValue");
const quantityInput = $("quantity");
const generateBtn = $("generateBtn");
const passwordList = $("passwordList");
const outputArea = $("outputArea");
const generatorError = $("generatorError");

const checkPassword = $("checkPassword");
const checkBtn = $("checkBtn");
const checkerError = $("checkerError");
const checkResult = $("checkResult");

let generatedPasswords = [];
let activeMode = "password";
let lastToastTimer;
 
function randInt(max) {
  if (
    !Number.isSafeInteger(max) ||
    max < 1 ||
    max > 0x100000000
  ) {
    throw new RangeError("Invalid random range.");
  }

  if (!window.crypto || !crypto.getRandomValues) {
    throw new Error("Secure random generation is not supported.");
  }

  const range = 0x100000000;
  const limit = Math.floor(range / max) * max;
  const buffer = new Uint32Array(1);

  do {
    crypto.getRandomValues(buffer);
  } while (buffer[0] >= limit);

  return buffer[0] % max;
}

 
function secureShuffle(array) {
  const result = [...array];

  for (let i = result.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    [result[i], result[j]] = [result[j], result[i]];
  }

  return result;
}
 

function getSelectedSets() {
  const selected = [];

  if ($("lower").checked) selected.push("lower");
  if ($("upper").checked) selected.push("upper");
  if ($("numbers").checked) selected.push("numbers");
  if ($("symbols").checked) selected.push("symbols");

  return selected;
}

function getFilteredSet(setName) {
  let characters = CHARSETS[setName];

  if ($("similar").checked) {
    characters = [...characters]
      .filter(char => !SIMILAR.includes(char))
      .join("");
  }

  return characters;
}

function generatePassword() {
  const length = Number(lengthInput.value);
  const selectedSets = getSelectedSets();

  if (selectedSets.length === 0) {
    throw new Error("Please select at least one character type.");
  }

  if (length < selectedSets.length) {
    throw new Error(
      "Password length must be at least the number of selected character types."
    );
  }

  
  const mandatory = selectedSets.map(setName => {
    const set = getFilteredSet(setName);

    if (!set.length) {
      throw new Error("A selected character set is empty.");
    }

    return set[randInt(set.length)];
  });

   
  const pool = selectedSets
    .map(getFilteredSet)
    .join("");

  // Fill remaining positions from the combined pool.
  const remaining = [];

  for (let i = mandatory.length; i < length; i++) {
    remaining.push(pool[randInt(pool.length)]);
  }

  // Shuffle all characters securely.
  const password = secureShuffle([
    ...mandatory,
    ...remaining
  ]).join("");

  return {
    password,
    entropy: length * Math.log2(pool.length)
  };
}

// =====================================
// 3. PASSPHRASE GENERATION
// =====================================

function generatePassphrase() {
  const count = Number($("wordCount").value);
  const separator = $("separator").value;

  const selectedWords = [];

  for (let i = 0; i < count; i++) {
    selectedWords.push(WORDS[randInt(WORDS.length)]);
  }

  const phrase = selectedWords.join(separator);

  return {
    password: phrase,
    entropy: count * Math.log2(WORDS.length),
    type: "passphrase"
  };
}

// =====================================
// 4. ENTROPY AND CRACK TIME
// =====================================

function entropyBits(poolSize, length) {
  if (poolSize <= 1 || length <= 0) return 0;
  return length * Math.log2(poolSize);
}

function humaniseDuration(bits) {
  // Illustrative average-case offline attack estimate:
  // 2^(bits - 1) guesses at 10 billion guesses/second.
  const logSeconds = (bits - 1) * Math.LN2 - Math.log(1e10);

  if (bits <= 1) return "Less than a second";

  const units = [
    ["years", Math.log(365.25 * 24 * 60 * 60)],
    ["days", Math.log(24 * 60 * 60)],
    ["hours", Math.log(60 * 60)],
    ["minutes", Math.log(60)],
    ["seconds", 0]
  ];

  for (const [name, logUnit] of units) {
    const logValue = logSeconds - logUnit;

    if (logValue >= 0) {
      if (logValue > Math.log(Number.MAX_SAFE_INTEGER)) {
        return "Extremely long";
      }

      const value = Math.max(1, Math.round(Math.exp(logValue)));
      return `${value.toLocaleString()} ${name}`;
    }
  }

  return "Less than a second";
}

function crackTime(bits) {
  return humaniseDuration(bits);
}

// =====================================
// 5. TOAST MESSAGE
// =====================================

function showToast(message) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.add("show");

  clearTimeout(lastToastTimer);

  lastToastTimer = setTimeout(() => {
    toast.classList.remove("show");
  }, 2500);
}

// =====================================
// 6. GENERATE MULTIPLE PASSWORDS
// =====================================

function handleGenerate() {
  generatorError.textContent = "";
  passwordList.innerHTML = "";

  try {
    const quantity = Number(quantityInput.value);

    if (
      !Number.isInteger(quantity) ||
      quantity < 1 ||
      quantity > 20
    ) {
      throw new Error("Choose a quantity between 1 and 20.");
    }

    generatedPasswords = [];

    for (let i = 0; i < quantity; i++) {
      const result = activeMode === "password"
        ? generatePassword()
        : generatePassphrase();

      generatedPasswords.push(result);
    }

    displayPasswords();
    outputArea.classList.remove("hidden");

    showToast("Passwords generated successfully!");

  } catch (error) {
    generatorError.textContent = error.message;
    outputArea.classList.add("hidden");
  }
}

function displayPasswords() {
  passwordList.innerHTML = "";

  generatedPasswords.forEach((item, index) => {
    const row = document.createElement("div");
    row.className = "password-item";

    const code = document.createElement("code");
    code.textContent = `${index + 1}. ${item.password}`;

    const copyButton = document.createElement("button");
    copyButton.className = "small-btn";
    copyButton.textContent = "Copy";
    copyButton.type = "button";

    copyButton.addEventListener("click", () => {
      copyText(item.password);
    });

    row.append(code, copyButton);
    passwordList.appendChild(row);
  });
}

// =====================================
// 7. COPY AND DOWNLOAD
// =====================================

async function copyText(text) {
  try {
    if (!navigator.clipboard || !window.isSecureContext) {
      throw new Error("Clipboard requires HTTPS or localhost.");
    }

    await navigator.clipboard.writeText(text);
    showToast("Copied to clipboard!");
  } catch {
    showToast("Copy unavailable. Select and copy manually.");
  }
}

$("copyAllBtn").addEventListener("click", () => {
  if (!generatedPasswords.length) return;

  const text = generatedPasswords
    .map(item => item.password)
    .join("\n");

  copyText(text);
});

$("downloadBtn").addEventListener("click", () => {
  if (!generatedPasswords.length) return;

  const text = generatedPasswords
    .map(item => item.password)
    .join("\n");

  const blob = new Blob([text], {
    type: "text/plain;charset=utf-8"
  });

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = "generated-passwords.txt";
  document.body.appendChild(link);
  link.click();
  link.remove();

  URL.revokeObjectURL(url);
  showToast("Download started. Keep the file secure.");
});

// User explicitly chooses to print the displayed passwords.
$("printBtn").addEventListener("click", () => {
  if (!generatedPasswords.length) return;

  const confirmed = confirm(
    "The printed page will contain your generated passwords. " +
    "Only continue if you can keep the printed copy secure."
  );

  if (confirmed) window.print();
});

// =====================================
// 8. PASSWORD CHECKER
// =====================================

function checkStrength(password) {
  const suggestions = [];
  const breakdown = [];

  let score = 0;
  let bits = 0;

  const length = password.length;
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  // Character pool is only a starting point.
  let pool = 0;

  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasNumber) pool += 10;
  if (hasSymbol) pool += 32;

  const baseBits = pool > 1
    ? entropyBits(pool, length)
    : 0;

  // Basic length assessment
  if (length >= 16) {
    score += 2;
    breakdown.push("Good length.");
  } else if (length >= 12) {
    score += 1;
    breakdown.push("Reasonable length.");
  } else {
    suggestions.push("Use at least 12–16 characters.");
    breakdown.push("Short password.");
  }

  // Character variety
  const variety = [hasLower, hasUpper, hasNumber, hasSymbol]
    .filter(Boolean).length;

  score += variety;

  if (variety < 3) {
    suggestions.push("Use a wider variety of characters.");
  } else {
    breakdown.push("Good character variety.");
  }

  // Common password detection
  const normalized = password.toLowerCase();

  const isCommon = COMMON_PASSWORDS.includes(normalized);

  if (isCommon) {
    score = 0;
    suggestions.push("Avoid common passwords and predictable variations.");
    breakdown.push("Matches a common password.");
  }

  // Keyboard pattern detection
  const keyboardPattern =
    /qwerty|asdf|zxcv|12345|98765|qwert|1qaz/i.test(password);

  if (keyboardPattern) {
    score -= 2;
    suggestions.push("Avoid keyboard sequences and number sequences.");
    breakdown.push("Contains a predictable sequence.");
  }

  // Sequential character detection
  let sequential = false;

  for (let i = 0; i < password.length - 2; i++) {
    const a = password.charCodeAt(i);
    const b = password.charCodeAt(i + 1);
    const c = password.charCodeAt(i + 2);

    if (
      (b === a + 1 && c === b + 1) ||
      (b === a - 1 && c === b - 1)
    ) {
      sequential = true;
      break;
    }
  }

  if (sequential) {
    score -= 1;
    suggestions.push("Avoid consecutive characters like abc or 123.");
    breakdown.push("Contains a sequential pattern.");
  }

  // Repeated characters
  if (/(.)\1{2,}/.test(password)) {
    score -= 2;
    suggestions.push("Avoid repeating the same character many times.");
    breakdown.push("Contains repeated characters.");
  }

  // Simple date/year suffix check
  if (/(19|20)\d{2}$/.test(password)) {
    score -= 1;
    suggestions.push("Avoid predictable year suffixes.");
    breakdown.push("Ends with a year pattern.");
  }

  // Predictable word substitutions
  if (/p@ssw[o0]rd|passw[o0]rd|p[a4]ssw[o0]rd/i.test(password)) {
    score = Math.min(score, 1);
    suggestions.push("Changing letters to similar symbols is predictable.");
    breakdown.push("Contains a predictable password variation.");
  }

  // Rough heuristic entropy estimate for human-selected passwords.
  // This is NOT a real attacker guess model.
  let estimatedBits = baseBits;

  if (isCommon) {
    estimatedBits = Math.min(estimatedBits, 10);
  } else {
    if (keyboardPattern) estimatedBits *= 0.45;
    if (sequential) estimatedBits *= 0.75;
    if (/(.)\1{2,}/.test(password)) estimatedBits *= 0.65;
    if (/(19|20)\d{2}$/.test(password)) estimatedBits *= 0.8;
    if (/p@ssw[o0]rd|passw[o0]rd|p[a4]ssw[o0]rd/i.test(password)) {
      estimatedBits *= 0.45;
    }
  }

  estimatedBits = Math.max(0, estimatedBits);

  // Determine strength band.
  let label;
  let percentage;

  score = Math.max(0, Math.min(score, 8));

  if (score <= 2 || estimatedBits < 25) {
    label = "Weak";
    percentage = 20;
  } else if (score <= 4 || estimatedBits < 40) {
    label = "Medium";
    percentage = 45;
  } else if (score <= 6 || estimatedBits < 60) {
    label = "Strong";
    percentage = 70;
  } else {
    label = "Very Strong";
    percentage = 100;
  }

  if (suggestions.length === 0) {
    suggestions.push("Continue using unique passwords for every account.");
    suggestions.push("Consider enabling multi-factor authentication.");
  }

  return {
    label,
    percentage,
    estimatedBits,
    breakdown,
    suggestions
  };
}

// =====================================
// 9. DISPLAY CHECKER RESULT
// =====================================

function handleCheck() {
  checkerError.textContent = "";

  const password = checkPassword.value;

  if (!password) {
    checkerError.textContent = "Please enter a password.";
    checkResult.classList.add("hidden");
    return;
  }

  if (password.length > 256) {
    checkerError.textContent = "Password is too long to check.";
    checkResult.classList.add("hidden");
    return;
  }

  const result = checkStrength(password);

  $("strengthLabel").textContent = result.label;
  $("strengthBar").style.width = result.percentage + "%";

  $("entropyValue").textContent =
    result.estimatedBits.toFixed(1) + " bits (heuristic)";

  $("crackValue").textContent =
    crackTime(result.estimatedBits);

  const breakdownList = $("breakdown");
  const adviceList = $("advice");

  breakdownList.innerHTML = "";
  adviceList.innerHTML = "";

  result.breakdown.forEach(item => {
    const li = document.createElement("li");
    li.textContent = item;
    breakdownList.appendChild(li);
  });

  result.suggestions.forEach(item => {
    const li = document.createElement("li");
    li.textContent = item;
    adviceList.appendChild(li);
  });

  checkResult.classList.remove("hidden");
}

// =====================================
// 10. TABS
// =====================================

document.querySelectorAll(".tab").forEach(button => {
  button.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(tab => {
      tab.classList.remove("active");
    });

    document.querySelectorAll(".tab-panel").forEach(panel => {
      panel.classList.add("hidden");
    });

    button.classList.add("active");
    $(button.dataset.tab).classList.remove("hidden");

    activeMode = button.dataset.tab === "phrasePanel"
      ? "phrase"
      : "password";

    outputArea.classList.add("hidden");
    generatorError.textContent = "";
  });
});

// =====================================
// 11. THEME TOGGLE
// =====================================

const themeBtn = $("themeBtn");

function loadTheme() {
  const saved = localStorage.getItem("pw:theme");

  if (saved === "dark") {
    document.body.classList.add("dark");
    themeBtn.textContent = "☀️";
  }
}

themeBtn.addEventListener("click", () => {
  document.body.classList.toggle("dark");

  const dark = document.body.classList.contains("dark");

  themeBtn.textContent = dark ? "☀️" : "🌙";

  localStorage.setItem("pw:theme", dark ? "dark" : "light");
});

// =====================================
// 12. SHOW / HIDE PASSWORD
// =====================================

$("showPassword").addEventListener("click", () => {
  const isHidden = checkPassword.type === "password";

  checkPassword.type = isHidden ? "text" : "password";
  $("showPassword").textContent = isHidden ? "Hide" : "Show";
});

// =====================================
// 13. KEYBOARD SHORTCUTS
// =====================================

document.addEventListener("keydown", event => {
  if (event.altKey && event.key.toLowerCase() === "g") {
    event.preventDefault();
    $("generator").scrollIntoView({ behavior: "smooth" });
  }

  if (event.altKey && event.key.toLowerCase() === "c") {
    event.preventDefault();
    $("checker").scrollIntoView({ behavior: "smooth" });
    checkPassword.focus();
  }

  if (
    event.ctrlKey &&
    event.key === "Enter" &&
    document.activeElement !== checkPassword
  ) {
    event.preventDefault();
    handleGenerate();
  }

  if (event.key === "Escape") {
    if (!checkResult.classList.contains("hidden")) {
      checkPassword.blur();
    }
  }
});

// =====================================
// 14. INPUT VALIDATION AND EVENTS
// =====================================

lengthInput.addEventListener("input", () => {
  lengthValue.textContent = lengthInput.value;
});

generateBtn.addEventListener("click", handleGenerate);
checkBtn.addEventListener("click", handleCheck);

// Clear old result when password is changed.
checkPassword.addEventListener("input", () => {
  checkResult.classList.add("hidden");
  checkerError.textContent = "";
});

// =====================================
// 15. INITIALIZE
// =====================================

loadTheme();
lengthValue.textContent = lengthInput.value;

console.log("SecurePass loaded successfully.");
console.log("Passwords are processed locally in this browser.");