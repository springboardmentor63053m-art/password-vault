// ============================================================================
// SecureVault - Strong Password Validation & Strength Assessment Engine
// ============================================================================

export const COMMON_PASSWORDS = new Set([
  "password", "password123", "123456", "12345678", "123456789", "1234567890",
  "qwerty", "qwerty123", "admin", "admin123", "administrator", "welcome",
  "welcome123", "letmein", "iloveyou", "securevault", "vault123", "abc123",
  "monkey", "dragon", "sunshine", "master", "masterpassword", "pass1234",
  "secret", "superman", "trustno1", "default", "changeme", "test1234",
  "football", "baseball", "access", "hello123", "login123"
]);

export const PREDICTABLE_PATTERNS = [
  "1234", "2345", "3456", "4567", "5678", "6789", "7890",
  "abcd", "bcde", "cdef", "defg", "efgh", "fghi", "ghij",
  "qwer", "wert", "erty", "rtyu", "tyui", "yuio", "uiop",
  "asdf", "sdfg", "dfgh", "fghj", "ghjk", "hjkl",
  "zxcv", "xcvb", "cvbn", "vbnm"
];

/**
 * Validates password and calculates score, checklist, and suggestions.
 * @param {string} password - The password to evaluate
 * @param {object} userContext - Optional context e.g. { email }
 * @returns {object} Validation analysis
 */
export function validatePassword(password = "", userContext = {}) {
  const pwd = String(password || "");
  const lower = pwd.toLowerCase();

  // Core requirements
  const hasLength = pwd.length >= 8;
  const isRecommended = pwd.length >= 12;
  const hasUpper = /[A-Z]/.test(pwd);
  const hasLower = /[a-z]/.test(pwd);
  const hasNumber = /[0-9]/.test(pwd);
  const hasSpecial = /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?~`]/.test(pwd);

  // Common password check
  const noCommon = !COMMON_PASSWORDS.has(lower);

  // Predictable pattern check (repeated >= 3 identical or sequential keyboard walk)
  const hasRepeated = /(.)\1{2,}/.test(lower);
  let hasSequential = false;
  let matchedSeq = "";
  for (const seq of PREDICTABLE_PATTERNS) {
    if (lower.includes(seq)) {
      hasSequential = true;
      matchedSeq = seq;
      break;
    }
  }
  const noPatterns = !hasRepeated && !hasSequential;

  // Personal info check (email prefix)
  let containsPersonal = false;
  if (userContext.email) {
    const emailPrefix = String(userContext.email).split("@")[0].toLowerCase().replace(/[^a-z0-9]/g, "");
    if (emailPrefix.length >= 3 && lower.includes(emailPrefix)) {
      containsPersonal = true;
    }
  }
  const noPersonalInfo = !containsPersonal;

  // Determine if all mandatory rules pass
  const meetsMandatory =
    hasLength &&
    hasUpper &&
    hasLower &&
    hasNumber &&
    hasSpecial &&
    noCommon &&
    noPatterns &&
    noPersonalInfo;

  // Calculate strength score (0 to 4)
  let score = 0;
  let percent = 0;
  let label = "Very Weak";
  let color = "#ef4444"; // red

  if (pwd.length === 0) {
    score = 0;
    percent = 0;
    label = "Very Weak";
    color = "#ef4444";
  } else {
    let points = 0;
    if (hasLength) points += 1;
    if (isRecommended) points += 1;
    if (hasUpper && hasLower) points += 1;
    if (hasNumber) points += 1;
    if (hasSpecial) points += 1;
    if (noCommon && noPatterns && noPersonalInfo) points += 1;

    if (!meetsMandatory) {
      // If any strict requirement fails, cap at Weak or Very Weak
      if (pwd.length < 8) {
        score = 0;
        percent = Math.min(20, pwd.length * 2.5);
        label = "Very Weak";
        color = "#ef4444";
      } else {
        score = 1;
        percent = 35;
        label = "Weak";
        color = "#f97316"; // orange
      }
    } else {
      // Meets all mandatory rules
      if (points <= 4) {
        score = 2;
        percent = 60;
        label = "Moderate";
        color = "#eab308"; // amber
      } else if (points === 5) {
        score = 3;
        percent = 80;
        label = "Strong";
        color = "#84cc16"; // light green
      } else {
        score = 4;
        percent = 100;
        label = "Very Strong";
        color = "#10b981"; // emerald green
      }
    }
  }

  // Checklist items
  const checks = [
    {
      id: "length",
      label: "Minimum 8 characters (12+ recommended)",
      passed: hasLength,
      bonus: isRecommended
    },
    {
      id: "uppercase",
      label: "At least one uppercase letter (A-Z)",
      passed: hasUpper
    },
    {
      id: "lowercase",
      label: "At least one lowercase letter (a-z)",
      passed: hasLower
    },
    {
      id: "number",
      label: "At least one number (0-9)",
      passed: hasNumber
    },
    {
      id: "special",
      label: "At least one special character (!@#$%^&*...)",
      passed: hasSpecial
    },
    {
      id: "patterns",
      label: "No common words or predictable patterns (1234, qwerty, aaaa)",
      passed: noCommon && noPatterns
    },
    {
      id: "personal",
      label: "No email address in password",
      passed: noPersonalInfo
    }
  ];

  // Missing requirements list (for concise display while typing)
  const missing = [];
  if (pwd.length > 0) {
    if (!hasLength) {
      missing.push(`At least 8 characters (${pwd.length}/8)`);
    }
    if (!hasUpper) missing.push("At least one uppercase letter (A-Z)");
    if (!hasLower) missing.push("At least one lowercase letter (a-z)");
    if (!hasNumber) missing.push("At least one number (0-9)");
    if (!hasSpecial) missing.push("At least one special character (!@#$%^&*...)");
    if (!noCommon) missing.push("Choose a less common passphrase");
    if (hasRepeated) missing.push("Avoid repeated characters (e.g. 'aaaa')");
    if (hasSequential) missing.push(`Avoid predictable sequence ('${matchedSeq}')`);
    if (!noPersonalInfo) missing.push("Do not include your email address");
  }

  let missingSummary = "";
  if (missing.length > 0) {
    if (missing.length === 1) {
      missingSummary = missing[0];
    } else if (missing.length === 2) {
      missingSummary = `${missing[0]} and ${missing[1]}`;
    } else {
      missingSummary = `${missing.slice(0, -1).join(", ")}, and ${missing[missing.length - 1]}`;
    }
  }

  // Suggestions & warnings
  const suggestions = [];
  const errors = [];

  if (pwd.length > 0) {
    if (!hasLength) {
      errors.push("Password must be at least 8 characters long.");
    }

    if (!hasUpper) errors.push("Include at least one uppercase letter (A-Z).");
    if (!hasLower) errors.push("Include at least one lowercase letter (a-z).");
    if (!hasNumber) errors.push("Include at least one number (0-9).");
    if (!hasSpecial) errors.push("Include at least one special symbol (!@#$%^&*...).");

    if (!noCommon) {
      errors.push("This password is too common and easily guessed. Choose a more unique phrase.");
    }
    if (hasRepeated) {
      errors.push("Avoid repeated characters like 'aaaa' or '1111'.");
    }
    if (hasSequential) {
      errors.push(`Avoid keyboard walks and sequential sequences like '${matchedSeq || "1234"}'.`);
    }
    if (containsPersonal) {
      errors.push("Do not include your email address in your password.");
    }
  }

  return {
    valid: meetsMandatory,
    score,
    percent,
    label,
    color,
    checks,
    missing,
    missingSummary,
    passwordLength: pwd.length,
    suggestions,
    errors
  };
}
