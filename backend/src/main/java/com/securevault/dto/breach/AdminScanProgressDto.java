package com.securevault.dto.breach;

public class AdminScanProgressDto {
    private boolean running;
    private int processed;
    private int total;

    public AdminScanProgressDto() {
    }

    public AdminScanProgressDto(boolean running, int processed, int total) {
        this.running = running;
        this.processed = processed;
        this.total = total;
    }

    public boolean isRunning() { return running; }
    public void setRunning(boolean running) { this.running = running; }

    public int getProcessed() { return processed; }
    public void setProcessed(int processed) { this.processed = processed; }

    public int getTotal() { return total; }
    public void setTotal(int total) { this.total = total; }
}
