package com.securevault;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

@SpringBootTest
public class SchemaInspectionTest {

    @Autowired
    private DataSource dataSource;

    @Test
    public void inspectData() throws Exception {
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement()) {

            System.out.println("=== Existing devices count and sample ===");
            try (ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM devices")) {
                if (rs.next()) {
                    System.out.println("Total devices: " + rs.getInt(1));
                }
            }
            try (ResultSet rs = stmt.executeQuery("SELECT device_id, user_id, device_name, is_trusted, is_recognized FROM devices LIMIT 5")) {
                while (rs.next()) {
                    System.out.printf("  Device: id=%s, user=%s, name=%s, trusted=%s, recognized=%s%n",
                            rs.getString(1), rs.getString(2), rs.getString(3), rs.getBoolean(4), rs.getBoolean(5));
                }
            }

            System.out.println("\n=== Existing sessions count and sample ===");
            try (ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM sessions")) {
                if (rs.next()) {
                    System.out.println("Total sessions: " + rs.getInt(1));
                }
            }
            try (ResultSet rs = stmt.executeQuery("SELECT session_id, user_id, device_id, browser, ip_address, revoked_at FROM sessions LIMIT 5")) {
                while (rs.next()) {
                    System.out.printf("  Session: id=%d, user=%s, device=%s, browser=%s, ip=%s, revoked=%s%n",
                            rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), rs.getString(6));
                }
            }
        }
    }
}
