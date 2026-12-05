package com.securevault.security;

import java.util.*;
import java.util.regex.Pattern;

public class PasswordValidator {

    public static final int MIN_LENGTH = 8;
    public static final int RECOMMENDED_LENGTH = 12;

    private static final Pattern UPPERCASE = Pattern.compile("[A-Z]");
    private static final Pattern LOWERCASE = Pattern.compile("[a-z]");
    private static final Pattern DIGIT = Pattern.compile("[0-9]");
    private static final Pattern SPECIAL = Pattern.compile("[!@#$%^&*()_+\\-=\\[\\]{};':\"\\\\|,.<>\\/?~`]");

    // Common weak passwords
    private static final Set<String> COMMON_PASSWORDS = Set.of(
            "password", "password123", "123456", "12345678", "123456789", "1234567890",
            "qwerty", "qwerty123", "admin", "admin123", "administrator", "welcome",
            "welcome123", "letmein", "iloveyou", "securevault", "vault123", "abc123",
            "monkey", "dragon", "sunshine", "master", "masterpassword", "pass1234",
            "secret", "superman", "trustno1", "default", "changeme", "test1234",
            "football", "baseball", "access", "hello123", "login123"
    );

    // Predictable keyboard walks & sequences
    private static final List<String> PREDICTABLE_SEQUENCES = List.of(
            "1234", "2345", "3456", "4567", "5678", "6789", "7890",
            "abcd", "bcde", "cdef", "defg", "efgh", "fghi", "ghij",
            "qwer", "wert", "erty", "rtyu", "tyui", "yuio", "uiop",
            "asdf", "sdfg", "dfgh", "fghj", "ghjk", "hjkl",
            "zxcv", "xcvb", "cvbn", "vbnm"
    );

    public record ValidationResult(boolean valid, int score, String strengthLabel, List<String> errors, List<String> suggestions) {}

    public static ValidationResult validate(String password, String fullName, String email) {
        List<String> errors = new ArrayList<>();
        List<String> suggestions = new ArrayList<>();

        if (password == null || password.length() < MIN_LENGTH) {
            errors.add("Password must be at least " + MIN_LENGTH + " characters long (12+ recommended).");
        }

        if (password == null || !UPPERCASE.matcher(password).find()) {
            errors.add("Password must contain at least one uppercase letter (A-Z).");
        }

        if (password == null || !LOWERCASE.matcher(password).find()) {
            errors.add("Password must contain at least one lowercase letter (a-z).");
        }

        if (password == null || !DIGIT.matcher(password).find()) {
            errors.add("Password must contain at least one number (0-9).");
        }

        if (password == null || !SPECIAL.matcher(password).find()) {
            errors.add("Password must contain at least one special character (!@#$%^&*...).");
        }

        if (password != null) {
            String lower = password.toLowerCase();

            // Check common passwords
            if (COMMON_PASSWORDS.contains(lower)) {
                errors.add("Password is too common and easily guessed. Please choose a unique passphrase.");
            }

            // Check repeated characters (e.g., aaaa, 1111)
            if (Pattern.compile("(.)\\1{2,}").matcher(lower).find()) {
                errors.add("Password contains excessive repeating characters (e.g. 'aaaa' or '1111').");
            }

            // Check predictable sequences (e.g. 1234, qwerty)
            for (String seq : PREDICTABLE_SEQUENCES) {
                if (lower.contains(seq)) {
                    errors.add("Password contains a predictable pattern or keyboard sequence ('" + seq + "').");
                    break;
                }
            }

            // Check personal info (email handle)
            if (email != null && !email.isBlank()) {
                String emailPrefix = email.split("@")[0].toLowerCase().replaceAll("[^a-z0-9]", "");
                if (emailPrefix.length() >= 3 && lower.contains(emailPrefix)) {
                    errors.add("Password must not contain your email address.");
                }
            }
        }

        int score = calculateScore(password, errors.isEmpty());
        String strengthLabel = getStrengthLabel(score);

        return new ValidationResult(errors.isEmpty(), score, strengthLabel, errors, suggestions);
    }

    public static int calculateScore(String password, boolean passesStrictRules) {
        if (password == null || password.length() < 6) return 0;
        int points = 0;
        if (password.length() >= 8) points++;
        if (password.length() >= 12) points++;
        if (UPPERCASE.matcher(password).find() && LOWERCASE.matcher(password).find()) points++;
        if (DIGIT.matcher(password).find()) points++;
        if (SPECIAL.matcher(password).find()) points++;

        if (!passesStrictRules) {
            return (password.length() < 8) ? 0 : 1;
        }

        if (points <= 3) return 2; // Moderate
        if (points == 4) return 3; // Strong
        return 4; // Very Strong
    }

    public static String getStrengthLabel(int score) {
        return switch (score) {
            case 0 -> "Very Weak";
            case 1 -> "Weak";
            case 2 -> "Moderate";
            case 3 -> "Strong";
            case 4 -> "Very Strong";
            default -> "Weak";
        };
    }
}
