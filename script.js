// Password Strength Checker logic

const passwordInput = document.getElementById("password-input");
const toggleVisibilityBtn = document.getElementById("toggle-visibility");
const strengthBar = document.getElementById("strength-bar");
const strengthText = document.getElementById("strength-text");
const crackTimeText = document.getElementById("crack-time-text");
const feedbackList = document.getElementById("feedback-list");
const generatePasswordBtn = document.getElementById("generate-password-btn");
const generatedPasswordText = document.getElementById("generated-password-text");
const copyPasswordBtn = document.getElementById("copy-password-btn");
const requirementsList = document.getElementById("requirements-list");
const exampleTransformText = document.getElementById("example-transform-text");
const suggestionsTipText = document.getElementById("suggestions-tip-text");
const requirementsProgressText = document.getElementById("requirements-progress-text");
const themeToggleBtn = document.getElementById("theme-toggle-btn");

// Top common passwords (trimmed list, can be extended)
const COMMON_PASSWORDS = [
  "123456",
  "password",
  "123456789",
  "12345",
  "12345678",
  "qwerty",
  "111111",
  "123123",
  "abc123",
  "password1",
  "password123",
  "letmein",
  "welcome",
  "monkey",
  "dragon",
  "admin",
  "login",
  "qwerty123",
  "iloveyou",
  "654321",
  "123321",
  "qwertyuiop",
  "1q2w3e4r",
  "zaq12wsx",
  "football",
  "princess",
  "sunshine",
  "master",
  "hello"
  // ... extend to top 100 if desired
];

const KEYBOARD_PATTERNS = [
  "qwerty",
  "asdfgh",
  "zxcvbn",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  "12345",
  "123456",
  "1234567",
  "12345678",
  "123456789",
  "0987654321"
];

function hasSequentialPattern(password) {
  const sequences = [
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "0123456789"
  ];

  const lower = password.toLowerCase();
  const minSeqLen = 3;

  for (const seq of sequences) {
    for (let i = 0; i <= seq.length - minSeqLen; i++) {
      const sub = seq.slice(i, i + minSeqLen);
      if (lower.includes(sub)) {
        return true;
      }
    }
  }

  return false;
}

function hasRepeatedCharacters(password) {
  // Detect three or more of the same character in a row
  return /(.)\1\1/.test(password);
}

function matchesKeyboardPattern(password) {
  const lower = password.toLowerCase();
  return KEYBOARD_PATTERNS.some((pattern) => lower.includes(pattern));
}

function matchesCommonPassword(password) {
  const lower = password.toLowerCase();
  return COMMON_PASSWORDS.includes(lower);
}

function looksLikeDate(password) {
  // Simple date-like patterns: ddmmyyyy, mmddyyyy, yyyyMMdd, ddmmyy, mmddyy
  const datePatterns = [
    /^\d{2}[\/\-]?\d{2}[\/\-]?\d{4}$/, // ddmmyyyy or mmddyyyy with optional separators
    /^\d{4}[\/\-]?\d{2}[\/\-]?\d{2}$/, // yyyyMMdd
    /^\d{2}[\/\-]?\d{2}[\/\-]?\d{2}$/ // ddmmyy or mmddyy
  ];
  return datePatterns.some((re) => re.test(password));
}

/**
 * Analyze password patterns and return penalties + messages.
 */
function analyzePatterns(password) {
  const issues = [];
  let penalty = 0;

  if (!password) {
    return { penalty: 0, issues };
  }

  if (matchesCommonPassword(password)) {
    penalty -= 30;
    issues.push({
      type: "pattern",
      severity: "warning",
      message: "This password is in a list of very common passwords."
    });
  }

  if (matchesKeyboardPattern(password)) {
    penalty -= 20;
    issues.push({
      type: "pattern",
      severity: "warning",
      message: "This password contains an easy-to-guess keyboard pattern."
    });
  }

  if (hasRepeatedCharacters(password)) {
    penalty -= 15;
    issues.push({
      type: "pattern",
      severity: "warning",
      message: "This password has repeated characters in a row."
    });
  }

  if (hasSequentialPattern(password)) {
    penalty -= 10;
    issues.push({
      type: "pattern",
      severity: "warning",
      message: "This password includes simple sequential characters (e.g. abc, 123)."
    });
  }

  if (looksLikeDate(password)) {
    penalty -= 10;
    issues.push({
      type: "pattern",
      severity: "warning",
      message: "This password looks like a date, which is often easy to guess."
    });
  }

  return { penalty, issues };
}

/**
 * Estimate character set size and entropy (in bits).
 */
function estimateEntropy(password) {
  if (!password) {
    return { charsetSize: 0, entropyBits: 0 };
  }

  let charsetSize = 0;
  if (/[a-z]/.test(password)) charsetSize += 26;
  if (/[A-Z]/.test(password)) charsetSize += 26;
  if (/[0-9]/.test(password)) charsetSize += 10;
  if (/[^A-Za-z0-9]/.test(password)) charsetSize += 32; // rough estimate for symbols

  const length = password.length;
  const entropyBits = charsetSize > 0 ? length * Math.log2(charsetSize) : 0;

  return { charsetSize, entropyBits };
}

/**
 * Estimate "time to crack" as a human-readable string.
 * Uses a simple offline attack model (1e10 guesses / second).
 */
function estimateCrackTime(password) {
  if (!password) {
    return "N/A";
  }

  const { charsetSize } = estimateEntropy(password);
  const length = password.length;

  if (!charsetSize || !length) {
    return "Instantly";
  }

  const guessesPerSecond = 1e10;

  // Work in log10 space to avoid huge numbers:
  // timeSeconds ≈ 0.5 * charsetSize^length / guessesPerSecond
  const log10GuessesSpace = length * Math.log10(charsetSize);
  const log10TimeSeconds = log10GuessesSpace - Math.log10(guessesPerSecond) - Math.log10(2); // divide by 2 for average

  if (log10TimeSeconds < 0) return "less than 1 second";
  if (log10TimeSeconds < 1) return "a few seconds";
  if (log10TimeSeconds < 3) return "a few minutes";
  if (log10TimeSeconds < 5) return "a few hours";
  if (log10TimeSeconds < 7) return "a few days";
  if (log10TimeSeconds < 9) return "a few months";
  if (log10TimeSeconds < 11) return "a few years";
  if (log10TimeSeconds < 13) return "tens of years";
  if (log10TimeSeconds < 15) return "hundreds of years";
  if (log10TimeSeconds < 17) return "thousands of years";
  return "millions of years or more";
}

/**
 * Score password from 0–100 based on:
 * - Length
 * - Character variety (lower, upper, digits, symbols)
 * - Mixing of character types
 * - Pattern penalties (common, sequential, keyboard, repeated, date-like)
 */
function calculatePasswordScore(password) {
  if (!password) return 0;

  const length = password.length;
  let score = 0;

  // Length scoring
  if (length >= 8) {
    score += 30; // baseline for minimum recommended length

    if (length >= 12 && length < 16) {
      score += 15;
    } else if (length >= 16) {
      score += 25;
    } else {
      // 8–11 chars gets a smaller bonus
      score += 5;
    }
  } else {
    // Shorter than 8: partial credit relative to length
    score += Math.min(20, length * 2);
  }

  // Character type checks
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);

  const varieties = [hasLower, hasUpper, hasNumber, hasSymbol].filter(Boolean).length;

  // Bonus for each variety
  score += varieties * 10; // up to +40

  // Extra bonus for strong mixing of types
  if (varieties >= 3 && length >= 10) {
    score += 10;
  }
  if (varieties === 4 && length >= 12) {
    score += 10;
  }

  // Slight penalty if only one type is used regardless of length
  if (varieties === 1 && length < 16) {
    score -= 10;
  }

  // Pattern analysis penalties
  const { penalty } = analyzePatterns(password);
  score += penalty;

  // Clamp score between 0 and 100
  score = Math.max(0, Math.min(100, score));

  return score;
}

/**
 * Map score to strength label and CSS class suffix.
 */
function getStrengthCategory(score) {
  if (score <= 20) {
    return { label: "Very Weak", className: "strength-weak" };
  }
  if (score <= 40) {
    return { label: "Weak", className: "strength-weak" };
  }
  if (score <= 60) {
    return { label: "Fair", className: "strength-fair" };
  }
  if (score <= 80) {
    return { label: "Good", className: "strength-good" };
  }
  return { label: "Strong", className: "strength-strong" };
}

/**
 * Apply theme (dark or light) and update toggle label.
 */
function applyTheme(theme) {
  const body = document.body;
  if (!body) return;

  const normalized = theme === "light" ? "light" : "dark";
  if (normalized === "light") {
    body.classList.add("light-theme");
  } else {
    body.classList.remove("light-theme");
  }

  if (themeToggleBtn) {
    themeToggleBtn.textContent = normalized === "light" ? "Dark mode" : "Light mode";
  }

  try {
    window.localStorage.setItem("password-checker-theme", normalized);
  } catch {
    // ignore storage errors
  }
}

/**
 * Generate a cryptographically strong random integer in [0, max).
 */
function getRandomIndex(max) {
  if (window.crypto && window.crypto.getRandomValues) {
    const array = new Uint32Array(1);
    window.crypto.getRandomValues(array);
    return array[0] % max;
  }
  return Math.floor(Math.random() * max);
}

/**
 * Generate a strong password with 16+ characters,
 * including upper, lower, digits, and symbols,
 * avoiding ambiguous characters (0/O, 1/l/I).
 */
function generateStrongPassword(length = 16) {
  const lower = "abcdefghjkmnpqrstuvwxyz"; // removed i, l, o
  const upper = "ABCDEFGHJKMNPQRSTUVWXYZ"; // removed I, L, O
  const digits = "23456789"; // removed 0, 1
  const symbols = "!@#$%^&*()-_=+[]{};:,.<>?";

  const all = lower + upper + digits + symbols;

  const chars = [];

  // Ensure at least one of each type
  chars.push(lower[getRandomIndex(lower.length)]);
  chars.push(upper[getRandomIndex(upper.length)]);
  chars.push(digits[getRandomIndex(digits.length)]);
  chars.push(symbols[getRandomIndex(symbols.length)]);

  while (chars.length < length) {
    chars.push(all[getRandomIndex(all.length)]);
  }

  // Shuffle
  for (let i = chars.length - 1; i > 0; i--) {
    const j = getRandomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join("");
}

/**
 * Utility to create a feedback list item with icon and text.
 */
function createFeedbackItem(kind, text) {
  const li = document.createElement("li");
  li.className = "feedback-item";

  const iconSpan = document.createElement("span");
  iconSpan.classList.add("feedback-icon");

  if (kind === "ok") {
    iconSpan.classList.add("feedback-icon-ok");
    iconSpan.textContent = "✓";
  } else if (kind === "issue") {
    iconSpan.classList.add("feedback-icon-issue");
    iconSpan.textContent = "✕";
  } else {
    iconSpan.classList.add("feedback-icon-warning");
    iconSpan.textContent = "!";
  }

  const textSpan = document.createElement("span");
  textSpan.className = "feedback-text";
  textSpan.textContent = text;

  li.appendChild(iconSpan);
  li.appendChild(textSpan);

  return li;
}

/**
 * Render feedback messages including strengths, improvements, and pattern warnings.
 */
function updateFeedback(password, score) {
  feedbackList.innerHTML = "";

  if (!password) {
    const li = document.createElement("li");
    li.className = "feedback-placeholder";
    li.textContent = "Start typing a password to see detailed feedback here.";
    feedbackList.appendChild(li);
    return;
  }

  const length = password.length;
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);

  const { issues } = analyzePatterns(password);

  // Length feedback
  const minLength = 8;
  const strongLength = 12;

  if (length >= strongLength) {
    feedbackList.appendChild(
      createFeedbackItem("ok", `Great length: ${length} characters. Longer passwords are much harder to crack.`)
    );
  } else if (length >= minLength) {
    const needed = strongLength - length;
    feedbackList.appendChild(
      createFeedbackItem(
        "warning",
        `Good start at ${length} characters. Add about ${needed} more character${needed > 1 ? "s" : ""} for stronger security.`
      )
    );
  } else {
    const needed = minLength - length;
    feedbackList.appendChild(
      createFeedbackItem(
        "issue",
        `Too short. Add at least ${needed} more character${needed > 1 ? "s" : ""} to reach the minimum of ${minLength}.`
      )
    );
  }

  // Complexity feedback
  feedbackList.appendChild(
    createFeedbackItem(
      hasLower ? "ok" : "issue",
      hasLower ? "Includes lowercase letters, which is good for variety." : "Add lowercase letters to diversify your password."
    )
  );

  feedbackList.appendChild(
    createFeedbackItem(
      hasUpper ? "ok" : "issue",
      hasUpper ? "Includes uppercase letters, increasing complexity." : "Add uppercase letters to make the password harder to guess."
    )
  );

  feedbackList.appendChild(
    createFeedbackItem(
      hasNumber ? "ok" : "issue",
      hasNumber ? "Includes numbers, which helps against simple word-based attacks." : "Add numbers to avoid using only letters."
    )
  );

  feedbackList.appendChild(
    createFeedbackItem(
      hasSymbol ? "ok" : "issue",
      hasSymbol
        ? "Includes symbols, which significantly increases the search space for attackers."
        : "Add special characters (like !, @, #, $) for extra strength."
    )
  );

  // Pattern warnings
  if (issues.length === 0) {
    feedbackList.appendChild(
      createFeedbackItem(
        "ok",
        "No obvious weak patterns (like '1234' or dates) were detected, which is great."
      )
    );
  } else {
    issues.forEach((issue) => {
      feedbackList.appendChild(
        createFeedbackItem("warning", issue.message)
      );
    });
  }

  // Security tip based on overall strength
  if (score < 40) {
    feedbackList.appendChild(
      createFeedbackItem(
        "issue",
        "Aim for a unique passphrase made of 3–5 random words plus numbers/symbols instead of simple patterns."
      )
    );
  } else if (score < 70) {
    feedbackList.appendChild(
      createFeedbackItem(
        "warning",
        "Consider extending the password and avoiding anything related to personal info (names, birthdays, etc.)."
      )
    );
  } else {
    feedbackList.appendChild(
      createFeedbackItem(
        "ok",
        "This looks strong. For best security, store it in a password manager and avoid reusing it on other sites."
      )
    );
  }
}

/**
 * Update requirements checklist and suggestion examples.
 */
function updateRequirementsAndSuggestions(password, score) {
  if (requirementsList) {
    requirementsList.innerHTML = "";

    const length = password.length;
    const hasLower = /[a-z]/.test(password);
    const hasUpper = /[A-Z]/.test(password);
    const hasNumber = /[0-9]/.test(password);
    const hasSymbol = /[^A-Za-z0-9]/.test(password);
    const { issues } = analyzePatterns(password);
    const inCommonList = matchesCommonPassword(password);

    const minLength = 8;
    const strongLength = 12;

    const lengthOk = length >= minLength;

    let metCount = 0;
    const totalRequirements = 7;

    // Length requirement
    const lengthItem = createFeedbackItem(
      lengthOk ? "ok" : "issue",
      "At least 8 characters (12+ recommended)."
    );
    lengthItem.classList.add("has-tooltip");
    lengthItem.setAttribute(
      "data-tooltip",
      "Longer passwords grow the attack space exponentially. Aim for 12+ characters when possible."
    );
    if (lengthOk) metCount += 1;
    requirementsList.appendChild(lengthItem);

    // Uppercase
    const upperItem = createFeedbackItem(
      hasUpper ? "ok" : "issue",
      "Contains uppercase letters."
    );
    upperItem.classList.add("has-tooltip");
    upperItem.setAttribute(
      "data-tooltip",
      "Uppercase characters make it harder for attackers to guess your password based only on common words."
    );
    if (hasUpper) metCount += 1;
    requirementsList.appendChild(upperItem);

    // Lowercase
    const lowerItem = createFeedbackItem(
      hasLower ? "ok" : "issue",
      "Contains lowercase letters."
    );
    lowerItem.classList.add("has-tooltip");
    lowerItem.setAttribute(
      "data-tooltip",
      "Lowercase letters ensure your password isn’t restricted to just numbers or symbols."
    );
    if (hasLower) metCount += 1;
    requirementsList.appendChild(lowerItem);

    // Numbers
    const numberItem = createFeedbackItem(
      hasNumber ? "ok" : "issue",
      "Contains numbers."
    );
    numberItem.classList.add("has-tooltip");
    numberItem.setAttribute(
      "data-tooltip",
      "Numbers break up dictionary words and add complexity to your password."
    );
    if (hasNumber) metCount += 1;
    requirementsList.appendChild(numberItem);

    // Symbols
    const symbolItem = createFeedbackItem(
      hasSymbol ? "ok" : "issue",
      "Contains special characters."
    );
    symbolItem.classList.add("has-tooltip");
    symbolItem.setAttribute(
      "data-tooltip",
      "Symbols increase the size of the character set attackers must search through."
    );
    if (hasSymbol) metCount += 1;
    requirementsList.appendChild(symbolItem);

    // Pattern requirement
    const patternOk = issues.length === 0;
    const patternItem = createFeedbackItem(
      patternOk ? "ok" : "warning",
      "No obvious keyboard, sequential, or date patterns."
    );
    patternItem.classList.add("has-tooltip");
    patternItem.setAttribute(
      "data-tooltip",
      "Avoid sequences like 1234, qwerty, or dates—these are the first things attackers try."
    );
    if (patternOk) metCount += 1;
    requirementsList.appendChild(patternItem);

    // Common password requirement
    const commonOk = !inCommonList;
    const commonItem = createFeedbackItem(
      commonOk ? "ok" : "warning",
      "Not found in a common password list."
    );
    commonItem.classList.add("has-tooltip");
    commonItem.setAttribute(
      "data-tooltip",
      "Common passwords like “password123” are widely known and trivial to crack."
    );
    if (commonOk) metCount += 1;
    requirementsList.appendChild(commonItem);

    // Progress indicator text
    if (requirementsProgressText) {
      const percent = Math.round((metCount / totalRequirements) * 100);
      requirementsProgressText.textContent = `${metCount} / ${totalRequirements} requirements met (${percent}%)`;
    }

    // If empty password, hint why many items are red without being harsh
    if (!password) {
      requirementsList.appendChild(
        createFeedbackItem(
          "warning",
          "Start typing above to see these checklist items turn green as you meet each requirement."
        )
      );
    }
  }

  // Suggestions: example transformation + tips
  if (exampleTransformText && suggestionsTipText) {
    if (!password) {
      exampleTransformText.textContent =
        'Example: "password123" → "P@ssw0rd!2026"';
      suggestionsTipText.textContent =
        'Tip: Turn a sentence into a password by using initials, numbers, and symbols (e.g. "I got my job in 2026!" → "Igmi2026!").';
      return;
    }

    // Build a simple transformed version of the current password
    let transformed = password;
    transformed = transformed
      .replace(/a/gi, "@")
      .replace(/s/gi, "$")
      .replace(/o/gi, "0")
      .replace(/i/gi, "1");

    if (!/[A-Z]/.test(transformed) && /[a-z]/.test(transformed)) {
      transformed = transformed.charAt(0).toUpperCase() + transformed.slice(1);
    }

    const year = new Date().getFullYear();
    if (!/[!@#$%^&*]/.test(transformed)) {
      transformed += "!";
    }
    transformed += year;

    exampleTransformText.textContent = `Example: "${password}" → "${transformed}"`;

    if (score < 40) {
      suggestionsTipText.textContent =
        "Try building a passphrase from 3–4 unrelated words and then tweak some letters into numbers or symbols.";
    } else if (score < 70) {
      suggestionsTipText.textContent =
        "You’re close. A bit more length and a few symbol/number tweaks can push this into the very strong range.";
    } else {
      suggestionsTipText.textContent =
        "This is already strong. The key now is to remember it safely, ideally using a password manager.";
    }
  }
}

/**
 * Update the strength bar, text, and feedback based on password.
 */
function updateStrengthUI(password) {
  const score = calculatePasswordScore(password);
  const category = getStrengthCategory(score);

  // Update bar width
  const widthPercent = score; // directly map 0–100 to percent
  strengthBar.style.width = `${widthPercent}%`;

  // Reset previous strength classes
  strengthBar.classList.remove("strength-weak", "strength-fair", "strength-good", "strength-strong");

  if (!password) {
    strengthText.textContent = "Start typing...";
    if (crackTimeText) {
      crackTimeText.textContent = "N/A";
    }
    updateFeedback("", 0);
    updateRequirementsAndSuggestions("", 0);
    return;
  }

  // Apply color class and text
  strengthBar.classList.add(category.className);
  strengthText.textContent = `${category.label} (${score})`;

  // Update estimated time to crack
  if (crackTimeText) {
    crackTimeText.textContent = estimateCrackTime(password);
  }

  // Update feedback list
  updateFeedback(password, score);
  updateRequirementsAndSuggestions(password, score);
}

// Basic show/hide toggle
if (toggleVisibilityBtn && passwordInput) {
  toggleVisibilityBtn.addEventListener("click", () => {
    const isHidden = passwordInput.type === "password";
    passwordInput.type = isHidden ? "text" : "password";
    toggleVisibilityBtn.textContent = isHidden ? "Hide" : "Show";
    toggleVisibilityBtn.setAttribute(
      "aria-label",
      isHidden ? "Hide password" : "Show password"
    );
    toggleVisibilityBtn.dataset.visible = String(!isHidden);
  });
}

// Real-time strength calculation
if (passwordInput) {
  passwordInput.addEventListener("input", (event) => {
    const value = event.target.value;
    updateStrengthUI(value);
  });
}

// Theme toggle
if (themeToggleBtn) {
  let initialTheme = "dark";
  try {
    const stored = window.localStorage.getItem("password-checker-theme");
    if (stored === "light" || stored === "dark") {
      initialTheme = stored;
    }
  } catch {
    // ignore storage errors
  }
  applyTheme(initialTheme);

  themeToggleBtn.addEventListener("click", () => {
    const currentIsLight = document.body.classList.contains("light-theme");
    applyTheme(currentIsLight ? "dark" : "light");
  });
}

// Generate strong password
if (generatePasswordBtn && passwordInput) {
  generatePasswordBtn.addEventListener("click", () => {
    const generated = generateStrongPassword(20);
    passwordInput.value = generated;
    updateStrengthUI(generated);
    if (generatedPasswordText) {
      generatedPasswordText.textContent = generated;
    }
  });
}

// Copy generated password to clipboard
if (copyPasswordBtn && generatedPasswordText) {
  copyPasswordBtn.addEventListener("click", async () => {
    const text = generatedPasswordText.textContent || "";
    if (!text || text.startsWith("Click \"Generate")) {
      return;
    }

    const originalLabel = copyPasswordBtn.textContent;

    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const textarea = document.createElement("textarea");
        textarea.value = text;
        textarea.style.position = "fixed";
        textarea.style.opacity = "0";
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand("copy");
        document.body.removeChild(textarea);
      }
      copyPasswordBtn.textContent = "Copied!";
      setTimeout(() => {
        copyPasswordBtn.textContent = originalLabel;
      }, 1500);
    } catch (e) {
      copyPasswordBtn.textContent = "Error";
      setTimeout(() => {
        copyPasswordBtn.textContent = originalLabel;
      }, 1500);
    }
  });
}
