export interface User { user_id: string; username: string }
export interface Target {
  target_id: string;
  target_url: string;
  authorization_status: boolean;
  authorization_reference: string;
  local_lab: boolean;
  created_at: string | null;
}
export interface Scan {
  scan_id: string;
  target_id: string;
  target_url: string;
  scan_type: "web" | "api";
  status: "queued" | "running" | "completed" | "cancelled" | "failed";
  progress: number;
  started_at: string | null;
  completed_at: string | null;
  error: string;
}
export interface Finding {
  finding_id: string;
  scan_id: string;
  title: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "informational";
  confidence: "high" | "medium" | "low";
  description: string;
  evidence: string;
  remediation: string;
  verification_status: string;
  affected_url: string;
  cvss: number | null;
}
