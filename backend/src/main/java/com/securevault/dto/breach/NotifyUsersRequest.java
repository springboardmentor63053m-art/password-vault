package com.securevault.dto.breach;

import java.util.List;

public class NotifyUsersRequest {
    private List<String> userIds;
    private String note;
    private List<String> caseIds;

    public List<String> getUserIds() { return userIds; }
    public void setUserIds(List<String> userIds) { this.userIds = userIds; }

    public String getNote() { return note; }
    public void setNote(String note) { this.note = note; }

    public List<String> getCaseIds() { return caseIds; }
    public void setCaseIds(List<String> caseIds) { this.caseIds = caseIds; }
}
