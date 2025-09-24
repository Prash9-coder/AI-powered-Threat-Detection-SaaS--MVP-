import { DetectionResults, LogEntries, HealthCheck, detectionResultsSchema, healthCheckSchema } from "@shared/schema";

const API_BASE_URL = '/api';

class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = 'ApiError';
  }
}

async function handleResponse(response: Response) {
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new ApiError(
      response.status,
      errorData.message || `HTTP ${response.status}: ${response.statusText}`
    );
  }
  return response.json();
}

export class ThreatDetectionApi {
  /**
   * Upload CSV file for threat detection
   */
  static async uploadCsv(file: File): Promise<DetectionResults> {
    const formData = new FormData();
    formData.append('file', file);

    const response = await fetch(`${API_BASE_URL}/detect`, {
      method: 'POST',
      body: formData,
    });

    const data = await handleResponse(response);
    return detectionResultsSchema.parse(data);
  }

  /**
   * Send JSON log entries for threat detection
   */
  static async detectThreats(logs: LogEntries): Promise<DetectionResults> {
    const response = await fetch(`${API_BASE_URL}/detect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(logs),
    });

    const data = await handleResponse(response);
    return detectionResultsSchema.parse(data);
  }

  /**
   * Health check endpoint
   */
  static async getHealth(): Promise<HealthCheck> {
    const response = await fetch(`${API_BASE_URL}/health`);
    const data = await handleResponse(response);
    return healthCheckSchema.parse(data);
  }
}

export { ApiError };
