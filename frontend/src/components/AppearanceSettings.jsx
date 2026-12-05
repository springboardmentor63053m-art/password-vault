import React, { useState, useEffect } from "react";
import { Sun, Moon, Check, CheckCircle } from "lucide-react";

export default function AppearanceSettings({ theme, onThemeChange, showToast }) {
  // Stored preference: "light" | "dark" | "system"
  const [preference, setPreference] = useState(() => {
    const stored = localStorage.getItem("sv_theme_preference") || localStorage.getItem("sv_theme") || "dark";
    // If user had "system" selected, migrate to their current effective theme
    if (stored === "system") {
      const effective = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
      localStorage.setItem("sv_theme_preference", effective);
      return effective;
    }
    return stored;
  });

  const isDark = theme === "dark";

  function handleSelectTheme(pref) {
    setPreference(pref);
    localStorage.setItem("sv_theme_preference", pref);

    if (onThemeChange) {
      onThemeChange(pref, pref);
    }
    if (showToast) {
      const label = pref === "dark" ? "Dark Theme" : "Light Theme";
      showToast(`Appearance updated to ${label}.`);
    }
  }

  return (
    <div className="sv-tab-pane sv-settings-pane">
      {/* Header */}
      <div className="sv-pane-header">
        <div className="sv-profile-header-title-row">
          <h2 className="sv-profile-pane-title">Appearance</h2>
          <p className="sv-profile-pane-subtitle">
            Customize how SecureVault looks across your devices. Choose between Light and Dark themes.
          </p>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 20, marginTop: 10 }}>
        {/* OPTION 1: Light Mode */}
        <div
          onClick={() => handleSelectTheme("light")}
          style={{
            cursor: "pointer",
            borderRadius: 16,
            border: preference === "light"
              ? `1.5px solid ${isDark ? "rgba(163, 214, 46, 0.55)" : "#166534"}`
              : "1px solid var(--sv-border)",
            background: "var(--sv-surface)",
            padding: 20,
            transition: "all 0.2s ease",
            position: "relative"
          }}
        >
          {/* Visual Mini Preview */}
          <div
            style={{
              height: 110,
              borderRadius: 10,
              background: "#f4faf6",
              border: "1px solid rgba(22, 163, 74, 0.2)",
              padding: 12,
              marginBottom: 16,
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
              boxShadow: "0 4px 12px rgba(16, 185, 129, 0.08)"
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <div style={{ display: "flex", gap: 6 }}>
                <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#ef4444" }} />
                <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#f59e0b" }} />
                <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#10b981" }} />
              </div>
              <div style={{ width: 36, height: 10, borderRadius: 4, background: "#16a34a" }} />
            </div>
            <div style={{ background: "#ffffff", borderRadius: 6, padding: "8px 10px", border: "1px solid rgba(22, 163, 74, 0.15)" }}>
              <div style={{ width: "60%", height: 6, borderRadius: 3, background: "#0f172a", marginBottom: 4 }} />
              <div style={{ width: "40%", height: 5, borderRadius: 3, background: "#94a3b8" }} />
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Sun size={20} style={{ color: preference === "light" ? "var(--sv-accent)" : "var(--sv-text-secondary)" }} />
              <div>
                <h4 style={{ margin: 0, fontSize: "16px", fontWeight: 700, color: "var(--sv-text-primary)" }}>Light Mode</h4>
                <p style={{ margin: "2px 0 0", fontSize: "13px", color: "var(--sv-text-secondary)" }}>
                  Clean white and emerald green Zoho-style theme.
                </p>
              </div>
            </div>
            <div
              style={{
                width: 22,
                height: 22,
                borderRadius: "50%",
                border: preference === "light" ? "none" : "2px solid var(--sv-border)",
                background: preference === "light" ? "var(--sv-accent)" : "transparent",
                color: "var(--sv-accent-text)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                flexShrink: 0
              }}
            >
              {preference === "light" && <Check size={14} />}
            </div>
          </div>
        </div>

        {/* OPTION 2: Dark Mode */}
        <div
          onClick={() => handleSelectTheme("dark")}
          style={{
            cursor: "pointer",
            borderRadius: 16,
            border: preference === "dark"
              ? `1.5px solid ${isDark ? "rgba(163, 214, 46, 0.55)" : "#166534"}`
              : "1px solid var(--sv-border)",
            background: "var(--sv-surface)",
            padding: 20,
            transition: "all 0.2s ease",
            position: "relative"
          }}
        >
          {/* Visual Mini Preview */}
          <div
            style={{
              height: 110,
              borderRadius: 10,
              background: "#0D0D0D",
              border: "1px solid #333333",
              padding: 12,
              marginBottom: 16,
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between"
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <div style={{ display: "flex", gap: 6 }}>
                <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#ef4444" }} />
                <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#f59e0b" }} />
                <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#A3D62E" }} />
              </div>
              <div style={{ width: 36, height: 10, borderRadius: 4, background: "#A3D62E" }} />
            </div>
            <div style={{ background: "#171717", borderRadius: 6, padding: "8px 10px", border: "1px solid #333333" }}>
              <div style={{ width: "60%", height: 6, borderRadius: 3, background: "#FFFFFF", marginBottom: 4 }} />
              <div style={{ width: "40%", height: 5, borderRadius: 3, background: "#A3A3A3" }} />
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Moon size={20} style={{ color: preference === "dark" ? "var(--sv-accent)" : "var(--sv-text-secondary)" }} />
              <div>
                <h4 style={{ margin: 0, fontSize: "16px", fontWeight: 700, color: "var(--sv-text-primary)" }}>Dark Mode</h4>
                <p style={{ margin: "2px 0 0", fontSize: "13px", color: "var(--sv-text-secondary)" }}>
                  Deep black and neon yellow identity.
                </p>
              </div>
            </div>
            <div
              style={{
                width: 22,
                height: 22,
                borderRadius: "50%",
                border: preference === "dark" ? "none" : "2px solid var(--sv-border)",
                background: preference === "dark" ? "var(--sv-accent)" : "transparent",
                color: "var(--sv-accent-text)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                flexShrink: 0
              }}
            >
              {preference === "dark" && <Check size={14} />}
            </div>
          </div>
        </div>

      </div>
    </div>
  );
}
