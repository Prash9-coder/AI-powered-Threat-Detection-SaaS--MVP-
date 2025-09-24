import { z } from "zod";

// Detection result schema
export const detectionResultSchema = z.object({
  time: z.string(),
  user: z.string(),
  ip: z.string(), 
  status: z.enum(['success', 'failed']),
  rule_flags: z.array(z.string()),
  risk_score: z.number().min(0).max(100)
});

export const detectionResultsSchema = z.array(detectionResultSchema);

export type DetectionResult = z.infer<typeof detectionResultSchema>;
export type DetectionResults = z.infer<typeof detectionResultsSchema>;

// Log entry schema for JSON input
export const logEntrySchema = z.object({
  time: z.string(),
  user: z.string(),
  ip: z.string(),
  status: z.enum(['success', 'failed'])
});

export const logEntriesSchema = z.array(logEntrySchema);

export type LogEntry = z.infer<typeof logEntrySchema>;
export type LogEntries = z.infer<typeof logEntriesSchema>;

// API response schemas
export const apiErrorSchema = z.object({
  error: z.string(),
  message: z.string().optional()
});

export const healthCheckSchema = z.object({
  status: z.literal('healthy'),
  timestamp: z.string(),
  ml_enabled: z.boolean()
});

export type ApiError = z.infer<typeof apiErrorSchema>;
export type HealthCheck = z.infer<typeof healthCheckSchema>;

// Metrics schema for dashboard
export const metricsSchema = z.object({
  totalThreats: z.number(),
  highRiskEvents: z.number(),
  blockedIPs: z.number(),
  successRate: z.number()
});

export type Metrics = z.infer<typeof metricsSchema>;

// Alert schema
export const alertSchema = z.object({
  id: z.string(),
  title: z.string(),
  description: z.string(),
  time: z.string(),
  severity: z.enum(['low', 'medium', 'high'])
});

export const alertsSchema = z.array(alertSchema);

export type Alert = z.infer<typeof alertSchema>;
export type Alerts = z.infer<typeof alertsSchema>;
