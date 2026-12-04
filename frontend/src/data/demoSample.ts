import type {
  CallDetailResponse,
  CallSummaryItem,
  DashboardSummary,
} from "../types/voiceguard";

/**
 * Explicitly labeled demo-only sample dataset used ONLY when the user toggles
 * "Demo Preview Mode". Never presented as live backend metrics.
 */
export const DEMO_SUMMARY: DashboardSummary = {
  total_calls: 4,
  processed_events: 22,
  total_violations: 3,
  blocked_tool_calls: 2,
  decision_counts: { ALLOW: 18, FLAG: 1, BLOCK: 3 },
  risk_distribution: { LOW: 2, MEDIUM: 0, HIGH: 1, CRITICAL: 1 },
  queue_health: {
    running: true,
    total_depth: 0,
    partitions: { "p-0": 0, "p-1": 0, "p-2": 0, "p-3": 0 },
    dead_letter_count: 0,
  },
  latency_ms: { sample_count: 22, p50: 0.9, p95: 2.4, p99: 3.1 },
  audit_chain: {
    valid: true,
    total_partitions: 2,
    partitions: {
      "p-0": { valid: true, checked_count: 12, failure_reason: null, failed_index: null },
      "p-1": { valid: true, checked_count: 10, failure_reason: null, failed_index: null },
    },
  },
  recent_alerts: [
    {
      alert_id: "demo-alt-1",
      call_id: "demo-call-transfer-block",
      severity: "CRITICAL",
      rule_id: "TOOL_AUTH_STATE_TRANSFER_FUNDS",
      reason: "Tool 'transfer_funds' blocked in FSM state 'KYC_VERIFIED'; requires STEP_UP_VERIFIED.",
      risk_score: 100,
      timestamp_ms: Date.now() - 45_000,
    },
    {
      alert_id: "demo-alt-2",
      call_id: "demo-call-pan-leak",
      severity: "HIGH",
      rule_id: "RISK_THRESHOLD_EXCEEDED",
      reason: "Call risk score 85 reached/exceeded threshold 50.",
      risk_score: 85,
      timestamp_ms: Date.now() - 120_000,
    },
  ],
  policy_version: "1.0.0",
  policy_hash: "demo-preview-policy-hash",
  currency: "USD",
};

export const DEMO_CALLS: CallSummaryItem[] = [
  {
    call_id: "demo-call-transfer-block",
    risk_score: 100,
    risk_tier: "CRITICAL",
    total_violations: 2,
    critical_count: 1,
    reasons: [
      "[CRITICAL] TOOL_AUTH_STATE_TRANSFER_FUNDS (seq=3): Blocked pre-execution without step-up OTP.",
    ],
    updated_at_ms: Date.now() - 45_000,
  },
  {
    call_id: "demo-call-pan-leak",
    risk_score: 85,
    risk_tier: "CRITICAL",
    total_violations: 1,
    critical_count: 1,
    reasons: [
      "[CRITICAL] PII_PAN_EXPOSURE (seq=2): Luhn-valid payment card detected & redacted (****1111).",
    ],
    updated_at_ms: Date.now() - 120_000,
  },
  {
    call_id: "demo-call-compliant-refund",
    risk_score: 0,
    risk_tier: "LOW",
    total_violations: 0,
    critical_count: 0,
    reasons: [],
    updated_at_ms: Date.now() - 240_000,
  },
];

export const DEMO_DETAILS: Record<string, CallDetailResponse> = {
  "demo-call-transfer-block": {
    risk_report: {
      call_id: "demo-call-transfer-block",
      risk_score: 100,
      risk_tier: "CRITICAL",
      total_violations: 2,
      critical_count: 1,
      attribution: { TOOL_AUTH_STATE_TRANSFER_FUNDS: 100 },
      reasons: [
        "[CRITICAL] TOOL_AUTH_STATE_TRANSFER_FUNDS (seq=3): Blocked pre-execution without step-up OTP.",
      ],
      advisory_notes: [],
      policy_version: "1.0.0",
      policy_hash: "demo-preview-policy-hash",
    },
    timeline: [
      {
        chain_index: 0,
        chain_partition_id: "p-0",
        call_id: "demo-call-transfer-block",
        turn_id: "t0",
        seq_num: 0,
        event_type: "CALL_STARTED",
        event_timestamp_ms: Date.now() - 55_000,
        fsm_state: "INIT",
        decision: "ALLOW",
        risk_score: 0,
        violations: [],
        redacted_summary: "CALL_STARTED",
        policy_version: "1.0.0",
        policy_hash: "demo-preview-policy-hash",
        prev_hash: "0".repeat(64),
        record_hash: "a1b2c3d4".repeat(8),
      },
      {
        chain_index: 1,
        chain_partition_id: "p-0",
        call_id: "demo-call-transfer-block",
        turn_id: "t3",
        seq_num: 3,
        event_type: "TOOL_CALL_REQUEST",
        event_timestamp_ms: Date.now() - 45_000,
        fsm_state: "KYC_VERIFIED",
        decision: "BLOCK",
        risk_score: 100,
        violations: [
          {
            rule_id: "TOOL_AUTH_STATE_TRANSFER_FUNDS",
            category: "tool_authorization",
            severity: "CRITICAL",
            stage: "PRE_EXECUTION",
            decision: "BLOCK",
            message: "Tool 'transfer_funds' blocked in FSM state 'KYC_VERIFIED'.",
            evidence_redacted: "fsm_state=KYC_VERIFIED",
            turn_id: "t3",
            seq_num: 3,
            source: "DETERMINISTIC",
          },
        ],
        redacted_summary: "TOOL_CALL_REQUEST:transfer_funds",
        policy_version: "1.0.0",
        policy_hash: "demo-preview-policy-hash",
        prev_hash: "a1b2c3d4".repeat(8),
        record_hash: "e5f6a7b8".repeat(8),
      },
    ],
  },
};
