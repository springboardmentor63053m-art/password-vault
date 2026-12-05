package com.securevault.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
public class EmailService {

    private static final Logger logger = LoggerFactory.getLogger(EmailService.class);

    private final Optional<JavaMailSender> mailSender;

    @Value("${spring.mail.username:noreply@securevault.io}")
    private String fromEmail;

    public EmailService(@Autowired(required = false) JavaMailSender mailSender) {
        this.mailSender = Optional.ofNullable(mailSender);
    }

    public boolean isSmtpConfigured() {
        return mailSender.isPresent();
    }

    /**
     * Sends a privacy-safe breach notification email to an administrator ONLY when SMTP is configured.
     * Never sends breach emails to standard users and never includes usernames, passwords, hashes, notes, or full URLs.
     */
    public boolean sendAdminBreachAlertEmail(String toAdminEmail, String summaryLine, String detailsLine) {
        if (mailSender.isEmpty() || toAdminEmail == null || toAdminEmail.isBlank()) {
            return false;
        }
        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(fromEmail);
            message.setTo(toAdminEmail);
            message.setSubject("SecureVault Alert — " + summaryLine);
            message.setText(
                    summaryLine + "\n" +
                    (detailsLine != null && !detailsLine.isBlank() ? detailsLine + "\n\n" : "\n") +
                    "Sign in to SecureVault and open Breach Monitoring to review the case and notify the user.\n\n" +
                    "— SecureVault Security Monitoring"
            );
            mailSender.get().send(message);
            return true;
        } catch (Exception e) {
            logger.warn("Failed to send admin breach alert email to {}: {}", toAdminEmail, e.getMessage());
            return false;
        }
    }
}
