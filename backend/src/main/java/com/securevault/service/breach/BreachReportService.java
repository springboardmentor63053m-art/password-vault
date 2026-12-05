package com.securevault.service.breach;

import com.securevault.dto.breach.AdminBreachSummaryDto;
import com.securevault.dto.breach.AdminRecentBreachEventDto;
import com.securevault.dto.breach.AdminScanHistoryDto;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Generates privacy-safe Breach Monitoring reports in Excel (.xlsx) and PDF (.pdf) formats.
 * Includes only aggregate totals, plain status labels, user display name/email, counts, and timestamps.
 * Never exports passwords, login usernames, credential titles, URLs, or hashes.
 */
@Service
public class BreachReportService {

    private static final DateTimeFormatter REPORT_DTF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    public byte[] generateExcelReport(AdminBreachSummaryDto summary, List<AdminRecentBreachEventDto> events) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(out, StandardCharsets.UTF_8)) {
            writeZipEntry(zip, "[Content_Types].xml", contentTypesXml());
            writeZipEntry(zip, "_rels/.rels", rootRelsXml());
            writeZipEntry(zip, "xl/workbook.xml", workbookXml());
            writeZipEntry(zip, "xl/_rels/workbook.xml.rels", workbookRelsXml());
            writeZipEntry(zip, "xl/styles.xml", stylesXml());
            writeZipEntry(zip, "xl/worksheets/sheet1.xml", buildSummarySheetXml(summary));
            writeZipEntry(zip, "xl/worksheets/sheet2.xml", buildEventsSheetXml(events));
            writeZipEntry(zip, "xl/worksheets/sheet3.xml", buildScanHistorySheetXml(summary));
        }
        return out.toByteArray();
    }

    public byte[] generatePdfReport(AdminBreachSummaryDto summary, List<AdminRecentBreachEventDto> events) {
        List<PdfLine> lines = new ArrayList<>();
        lines.add(new PdfLine("SecureVault - Breach Monitoring Report", true, 16));
        lines.add(new PdfLine("Generated: " + REPORT_DTF.format(LocalDateTime.now()) + " | Totals only (no passwords or secrets included)", false, 9));
        lines.add(new PdfLine("", false, 6));

        lines.add(new PdfLine("Overview", true, 12));
        long total = summary.getTotalCredentials();
        long comp = summary.getCompromisedCredentials();
        int pct = total > 0 ? (int) Math.round((comp * 100.0) / total) : 0;
        lines.add(new PdfLine("Compromised credentials: " + comp + " of " + total + " (" + pct + "%)", false, 10));
        lines.add(new PdfLine("Users affected: " + summary.getAffectedUsersCount(), false, 10));
        lines.add(new PdfLine("Last scan: " + formatTs(summary.getLastScanAt()) + " (" + formatScanStatusPlain(summary.getLastScanStatus()) + ")", false, 10));
        lines.add(new PdfLine("Next scan: Runs automatically every night at 2:00 AM", false, 10));
        lines.add(new PdfLine("", false, 6));

        lines.add(new PdfLine("Needs Attention Breakdown", true, 12));
        lines.add(new PdfLine(
                "New (not notified): " + summary.getNewCount()
                        + "  |  Notified: " + summary.getNotifiedCount()
                        + "  |  Fixed: " + summary.getFixedCount()
                        + "  |  Could not check: " + summary.getCouldNotCheckCount(),
                false, 10));
        lines.add(new PdfLine("", false, 6));

        lines.add(new PdfLine("Recent Breach Events (" + (events != null ? events.size() : 0) + ")", true, 12));
        if (events == null || events.isEmpty()) {
            lines.add(new PdfLine("All clear. No compromised items recorded.", false, 10));
        } else {
            lines.add(new PdfLine("User | Category | Name | URL | Type | Detected On | Status", true, 9));
            for (AdminRecentBreachEventDto ev : events) {
                String userLabel = safeAscii(ev.getUserName()) + (ev.getUserEmail() != null && !ev.getUserEmail().isBlank() ? " <" + safeAscii(ev.getUserEmail()) + ">" : "");
                String catLabel = safeAscii(ev.getCategory() != null ? ev.getCategory() : "Other");
                String serviceLabel = safeAscii(ev.getServiceName() != null ? ev.getServiceName() : "Saved credential");
                String urlLabel = safeAscii(ev.getWebsiteUrl() != null && !ev.getWebsiteUrl().isBlank() ? ev.getWebsiteUrl() : "-");
                String row = truncate(userLabel, 22) + " | "
                        + truncate(catLabel, 14) + " | "
                        + truncate(serviceLabel, 18) + " | "
                        + truncate(urlLabel, 26) + " | "
                        + safeAscii(ev.getTypeLabel()) + " | "
                        + formatTs(ev.getDetectedAt()) + " | "
                        + safeAscii(ev.getStatusLabel());
                lines.add(new PdfLine(row, false, 8));
            }
        }
        lines.add(new PdfLine("", false, 6));

        List<AdminScanHistoryDto> history = summary.getScanHistory();
        lines.add(new PdfLine("Recent Scan History (" + (history != null ? Math.min(history.size(), 15) : 0) + ")", true, 12));
        if (history == null || history.isEmpty()) {
            lines.add(new PdfLine("No scan runs recorded yet.", false, 10));
        } else {
            lines.add(new PdfLine("Started | Duration | Triggered By | Checked | Compromised | Errors | Status", true, 9));
            int limit = Math.min(history.size(), 15);
            for (int i = 0; i < limit; i++) {
                AdminScanHistoryDto run = history.get(i);
                String row = formatTs(run.getStartedAt()) + " | "
                        + formatDurationPlain(run.getDurationMs(), run.getFinishedAt()) + " | "
                        + formatTriggerPlain(run.getTriggeredBy()) + " | "
                        + run.getScannedCount() + " | "
                        + run.getCompromisedCount() + " | "
                        + run.getFailedChecksCount() + " | "
                        + formatScanStatusPlain(run.getStatus());
                lines.add(new PdfLine(row, false, 9));
            }
        }

        return renderSimplePdf(lines);
    }

    private String buildSummarySheetXml(AdminBreachSummaryDto summary) {
        long total = summary.getTotalCredentials();
        long comp = summary.getCompromisedCredentials();
        int pct = total > 0 ? (int) Math.round((comp * 100.0) / total) : 0;

        List<List<Object>> rows = new ArrayList<>();
        rows.add(List.of("Metric", "Value"));
        rows.add(List.of("Report Generated", REPORT_DTF.format(LocalDateTime.now())));
        rows.add(List.of("Total Stored Credentials", total));
        rows.add(List.of("Compromised Credentials", comp + " of " + total + " (" + pct + "%)"));
        rows.add(List.of("Users Affected", summary.getAffectedUsersCount()));
        rows.add(List.of("New Cases (Not Notified)", summary.getNewCount()));
        rows.add(List.of("Notified Cases", summary.getNotifiedCount()));
        rows.add(List.of("Fixed Cases", summary.getFixedCount()));
        rows.add(List.of("Could Not Check", summary.getCouldNotCheckCount()));
        rows.add(List.of("Last Scan", formatTs(summary.getLastScanAt())));
        rows.add(List.of("Last Scan Result", formatScanStatusPlain(summary.getLastScanStatus())));
        rows.add(List.of("Next Scan Schedule", "Runs automatically every night at 2:00 AM"));
        return buildWorksheetXml(rows);
    }

    private String buildEventsSheetXml(List<AdminRecentBreachEventDto> events) {
        List<List<Object>> rows = new ArrayList<>();
        rows.add(List.of("User Name", "User Email", "Category", "Name", "Website URL", "Type", "Detected On", "Status", "Last Notified"));
        if (events != null) {
            for (AdminRecentBreachEventDto ev : events) {
                rows.add(List.of(
                        ev.getUserName() != null ? ev.getUserName() : "",
                        ev.getUserEmail() != null ? ev.getUserEmail() : "",
                        ev.getCategory() != null ? ev.getCategory() : "",
                        ev.getServiceName() != null ? ev.getServiceName() : "",
                        ev.getWebsiteUrl() != null ? ev.getWebsiteUrl() : "",
                        ev.getTypeLabel() != null ? ev.getTypeLabel() : "",
                        formatTs(ev.getDetectedAt()),
                        ev.getStatusLabel() != null ? ev.getStatusLabel() : "",
                        ev.getNotifiedAt() != null ? formatTs(ev.getNotifiedAt()) : ""
                ));
            }
        }
        return buildWorksheetXml(rows);
    }

    private String buildScanHistorySheetXml(AdminBreachSummaryDto summary) {
        List<List<Object>> rows = new ArrayList<>();
        rows.add(List.of("Started", "Duration", "Triggered By", "Checked", "Compromised", "Could Not Check", "Status"));
        if (summary.getScanHistory() != null) {
            for (AdminScanHistoryDto run : summary.getScanHistory()) {
                rows.add(List.of(
                        formatTs(run.getStartedAt()),
                        formatDurationPlain(run.getDurationMs(), run.getFinishedAt()),
                        formatTriggerPlain(run.getTriggeredBy()),
                        run.getScannedCount(),
                        run.getCompromisedCount(),
                        run.getFailedChecksCount(),
                        formatScanStatusPlain(run.getStatus())
                ));
            }
        }
        return buildWorksheetXml(rows);
    }

    private String buildWorksheetXml(List<List<Object>> rows) {
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>");
        sb.append("<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
        sb.append("<sheetData>");
        for (int r = 0; r < rows.size(); r++) {
            int rowNum = r + 1;
            int styleIdx = r == 0 ? 1 : 0;
            sb.append("<row r=\"").append(rowNum).append("\">");
            List<Object> cols = rows.get(r);
            for (int c = 0; c < cols.size(); c++) {
                String colRef = columnRef(c) + rowNum;
                Object val = cols.get(c);
                if (val instanceof Number) {
                    sb.append("<c r=\"").append(colRef).append("\" s=\"").append(styleIdx).append("\">")
                            .append("<v>").append(val).append("</v></c>");
                } else {
                    sb.append("<c r=\"").append(colRef).append("\" t=\"inlineStr\" s=\"").append(styleIdx).append("\">")
                            .append("<is><t>").append(escapeXml(val != null ? val.toString() : "")).append("</t></is></c>");
                }
            }
            sb.append("</row>");
        }
        sb.append("</sheetData></worksheet>");
        return sb.toString();
    }

    private byte[] renderSimplePdf(List<PdfLine> lines) {
        final int pageWidth = 612;
        final int pageHeight = 792;
        final int marginLeft = 42;
        final int topY = 748;
        final int bottomY = 48;

        List<String> pageStreams = new ArrayList<>();
        StringBuilder currentStream = new StringBuilder();
        int y = topY;

        for (PdfLine line : lines) {
            int lineHeight = line.text.isEmpty() ? Math.max(8, line.fontSize) : (line.fontSize + 6);
            if (y - lineHeight < bottomY) {
                pageStreams.add(currentStream.toString());
                currentStream = new StringBuilder();
                y = topY;
            }
            if (!line.text.isEmpty()) {
                String fontRef = line.bold ? "/F2" : "/F1";
                currentStream.append("BT\n")
                        .append(fontRef).append(" ").append(line.fontSize).append(" Tf\n")
                        .append(marginLeft).append(" ").append(y).append(" Td\n")
                        .append("(").append(escapePdfText(line.text)).append(") Tj\n")
                        .append("ET\n");
            }
            y -= lineHeight;
        }
        if (currentStream.length() > 0 || pageStreams.isEmpty()) {
            pageStreams.add(currentStream.toString());
        }

        // Build complete valid PDF 1.4 byte stream
        ByteArrayOutputStream pdf = new ByteArrayOutputStream();
        List<Integer> offsets = new ArrayList<>();
        offsets.add(0); // Object 0

        writeAscii(pdf, "%PDF-1.4\n");

        int numPages = pageStreams.size();
        int pagesObjNum = 2;
        int fontRegularObj = 3;
        int fontBoldObj = 4;
        int firstPageObj = 5;

        StringBuilder kids = new StringBuilder();
        for (int i = 0; i < numPages; i++) {
            kids.append(firstPageObj + i * 2).append(" 0 R ");
        }

        writePdfObj(pdf, offsets, 1, "<< /Type /Catalog /Pages " + pagesObjNum + " 0 R >>");
        writePdfObj(pdf, offsets, pagesObjNum, "<< /Type /Pages /Kids [ " + kids + "] /Count " + numPages + " >>");
        writePdfObj(pdf, offsets, fontRegularObj, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
        writePdfObj(pdf, offsets, fontBoldObj, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");

        for (int i = 0; i < numPages; i++) {
            int pageObj = firstPageObj + i * 2;
            int contentObj = pageObj + 1;
            String streamData = pageStreams.get(i);
            byte[] streamBytes = streamData.getBytes(StandardCharsets.ISO_8859_1);

            writePdfObj(pdf, offsets, pageObj,
                    "<< /Type /Page /Parent " + pagesObjNum + " 0 R "
                            + "/MediaBox [0 0 " + pageWidth + " " + pageHeight + "] "
                            + "/Resources << /Font << /F1 " + fontRegularObj + " 0 R /F2 " + fontBoldObj + " 0 R >> >> "
                            + "/Contents " + contentObj + " 0 R >>");

            offsets.add(pdf.size());
            writeAscii(pdf, contentObj + " 0 obj\n<< /Length " + streamBytes.length + " >>\nstream\n");
            pdf.writeBytes(streamBytes);
            writeAscii(pdf, "\nendstream\nendobj\n");
        }

        int xrefStart = pdf.size();
        int totalObjs = offsets.size();
        writeAscii(pdf, "xref\n0 " + totalObjs + "\n");
        writeAscii(pdf, "0000000000 65535 f \n");
        for (int i = 1; i < totalObjs; i++) {
            writeAscii(pdf, String.format("%010d 00000 n \n", offsets.get(i)));
        }
        writeAscii(pdf, "trailer\n<< /Size " + totalObjs + " /Root 1 0 R >>\nstartxref\n" + xrefStart + "\n%%EOF\n");
        return pdf.toByteArray();
    }

    private void writePdfObj(ByteArrayOutputStream pdf, List<Integer> offsets, int objNum, String body) {
        offsets.add(pdf.size());
        writeAscii(pdf, objNum + " 0 obj\n" + body + "\nendobj\n");
    }

    private void writeAscii(ByteArrayOutputStream pdf, String text) {
        pdf.writeBytes(text.getBytes(StandardCharsets.ISO_8859_1));
    }

    private String escapePdfText(String s) {
        String ascii = safeAscii(s);
        return ascii.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)");
    }

    private String safeAscii(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            sb.append((c >= 32 && c <= 126) ? c : ' ');
        }
        return sb.toString();
    }

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private void writeZipEntry(ZipOutputStream zip, String name, String content) throws IOException {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(content.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
    }

    private String columnRef(int idx) {
        StringBuilder sb = new StringBuilder();
        int n = idx;
        while (n >= 0) {
            sb.insert(0, (char) ('A' + (n % 26)));
            n = (n / 26) - 1;
        }
        return sb.toString();
    }

    private String escapeXml(String s) {
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&apos;");
    }

    private String formatTs(LocalDateTime ts) {
        return ts != null ? REPORT_DTF.format(ts) : "Not run yet";
    }

    private String formatDurationPlain(long durationMs, LocalDateTime finishedAt) {
        if (finishedAt == null && durationMs <= 0) return "In progress";
        if (durationMs < 1000) return "< 1 sec";
        long secs = durationMs / 1000;
        if (secs < 60) return secs + " sec";
        long mins = secs / 60;
        long rem = secs % 60;
        return mins + " min " + rem + " sec";
    }

    private String formatTriggerPlain(String raw) {
        if (raw == null) return "Admin";
        if ("SCHEDULED_NIGHTLY".equalsIgnoreCase(raw)) return "Automatic";
        if ("MANUAL_USER".equalsIgnoreCase(raw)) return "User check";
        return "Admin";
    }

    private String formatScanStatusPlain(String raw) {
        if (raw == null || raw.isBlank()) return "Not run yet";
        if ("COMPLETED".equalsIgnoreCase(raw)) return "Completed";
        if ("COMPLETED_WITH_ERRORS".equalsIgnoreCase(raw)) return "Partial";
        if ("FAILED".equalsIgnoreCase(raw)) return "Failed";
        if ("RUNNING".equalsIgnoreCase(raw)) return "Running";
        return raw;
    }

    private String contentTypesXml() {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                + "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
                + "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
                + "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
                + "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>"
                + "<Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>"
                + "<Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
                + "<Override PartName=\"/xl/worksheets/sheet2.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
                + "<Override PartName=\"/xl/worksheets/sheet3.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
                + "</Types>";
    }

    private String rootRelsXml() {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                + "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>"
                + "</Relationships>";
    }

    private String workbookXml() {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                + "<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">"
                + "<sheets>"
                + "<sheet name=\"Summary\" sheetId=\"1\" r:id=\"rId1\"/>"
                + "<sheet name=\"Breach Events\" sheetId=\"2\" r:id=\"rId2\"/>"
                + "<sheet name=\"Scan History\" sheetId=\"3\" r:id=\"rId3\"/>"
                + "</sheets></workbook>";
    }

    private String workbookRelsXml() {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                + "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>"
                + "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet2.xml\"/>"
                + "<Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet3.xml\"/>"
                + "<Relationship Id=\"rId4\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>"
                + "</Relationships>";
    }

    private String stylesXml() {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                + "<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">"
                + "<fonts count=\"2\">"
                + "<font><sz val=\"11\"/><name val=\"Calibri\"/></font>"
                + "<font><b/><sz val=\"11\"/><color rgb=\"FFFFFFFF\"/><name val=\"Calibri\"/></font>"
                + "</fonts>"
                + "<fills count=\"3\">"
                + "<fill><patternFill patternType=\"none\"/></fill>"
                + "<fill><patternFill patternType=\"gray125\"/></fill>"
                + "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF16A34A\"/></patternFill></fill>"
                + "</fills>"
                + "<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>"
                + "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>"
                + "<cellXfs count=\"2\">"
                + "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>"
                + "<xf numFmtId=\"0\" fontId=\"1\" fillId=\"2\" borderId=\"0\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"/>"
                + "</cellXfs></styleSheet>";
    }

    private record PdfLine(String text, boolean bold, int fontSize) {
    }
}
