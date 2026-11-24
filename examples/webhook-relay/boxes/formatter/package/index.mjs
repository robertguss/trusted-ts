const PRIORITY_TAGS = new Set(["critical", "sev1", "security", "p0", "urgent"]);

export function renderAlertCard(title, labels) {
  const cleanTitle = String(title ?? "").trim() || "untitled-webhook";
  const normalized = Array.isArray(labels)
    ? labels
        .map((item) => String(item ?? "").trim().toLowerCase())
        .filter((item) => item.length > 0)
    : [];
  const hasPriority = normalized.some((tag) => PRIORITY_TAGS.has(tag));
  const tier = hasPriority ? "CRITICAL" : normalized.length > 0 ? "ELEVATED" : "INFO";
  const suffix = normalized.length > 0 ? ` [${normalized.join(", ")}]` : "";
  return `[${tier}] ${cleanTitle}${suffix}`;
}
