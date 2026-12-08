
/**
 * Convert backend UTC timestamps into Indian Standard Time.
 * Backend timestamps without a timezone suffix are treated as UTC.
 */

export function formatEventTimestamp(timestamp) {
  if (!timestamp) return "—";

  const timestampString = String(timestamp);

  // SQLite may return UTC timestamps without a timezone suffix.
  const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(timestampString);

  const utcTimestamp = hasTimezone
    ? timestampString
    : `${timestampString}Z`;

  const date = new Date(utcTimestamp);

  if (Number.isNaN(date.getTime())) {
    return "Invalid date";
  }

  return new Intl.DateTimeFormat("en-IN", {
    timeZone: "Asia/Kolkata",
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  }).format(date);
}
