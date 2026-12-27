import { describeApiError } from "@/lib/api";

const messages: Record<string, string> = {
  license_feature_unavailable: "Executive Risk Brief requires an active Enterprise or MSSP entitlement.",
  license_unavailable: "License verification is temporarily unavailable. Try again shortly.",
  report_actor_forbidden: "Your account is no longer allowed to generate this report or change its branding.",
  branding_version_conflict: "Another administrator changed the branding. Reload the saved profile before editing again.",
  branding_history_full: "The branding history is full. Existing reports retain their saved branding.",
  branding_unavailable: "The saved branding is temporarily unavailable.",
  branding_busy: "Branding is busy. Try again shortly.",
  invalid_logo: "The server rejected the PNG. Choose a valid single-frame PNG within the size and dimension limits.",
  branding_body_too_large: "The selected logo is too large.",
  branding_rate_limited: "Too many branding requests. Wait before trying again.",
  invalid_branding_input: "Check the display name, accent color and logo.",
  invalid_branding_snapshot: "The saved report branding could not be loaded.",
  invalid_report_sections: "The selected report sections are invalid.",
  report_generation_timeout: "The report exceeded the generation time limit. Try a smaller report.",
  report_storage_unavailable: "The report store is temporarily unavailable.",
  report_state_unavailable: "The report state is temporarily unavailable.",
  report_generation_failed: "The report could not be generated.",
  report_deleted: "The report was deleted during generation.",
  artifact_unavailable: "The saved PDF is no longer available.",
  celery_unavailable: "The report queue is temporarily unavailable.",
};

export function reportErrorMessage(code: string | null | undefined): string | undefined {
  return code && Object.hasOwn(messages, code) ? messages[code] : undefined;
}

export function reportActionError(error: unknown): string {
  const response = (error as { response?: { data?: { detail?: unknown; code?: unknown } } } | null)?.response;
  const code = response?.data?.detail ?? response?.data?.code;
  return (typeof code === "string" && reportErrorMessage(code)) || describeApiError(error);
}
