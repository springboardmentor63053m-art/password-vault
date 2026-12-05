package com.securevault.dto.breach;

import java.util.List;

public class NotifyUserRequest {
    private String userId;
    private String note;
    private List<String> caseIds;

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getNote() { return note; }
    public void setNote(String note) { this.note = note; }

    public List<String> getCaseIds() { return caseIds; }
    public void setCaseIds(List<String> caseIds) { this.caseIds = caseIds; }
}
