import type { AnalyzeResponse, HealthResponse } from '../types/forensics';

const API_BASE = 'https://docutrace.onrender.com/api';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch(`${API_BASE}/health`);
  if (!res.ok) {
    throw new ApiError(`Health check failed (HTTP ${res.status})`, res.status);
  }
  return (await res.json()) as HealthResponse;
}

export function analyzeFile(
  file: File,
  onUploadProgress?: (loaded: number, total: number) => void,
  onUploadComplete?: () => void
): Promise<AnalyzeResponse> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${API_BASE}/analyze`);
    xhr.timeout = 180_000; // 3 minutes to cover ClamAV + VirusTotal + PDF revision scans

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && onUploadProgress) {
        onUploadProgress(event.loaded, event.total);
      }
    };

    xhr.upload.onload = () => {
      if (onUploadComplete) {
        onUploadComplete();
      }
    };

    xhr.onload = () => {
      try {
        const parsed = JSON.parse(xhr.responseText || '{}');
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(parsed as AnalyzeResponse);
        } else {
          reject(
            new ApiError(
              parsed.error || `Analysis request failed (HTTP ${xhr.status}).`,
              xhr.status
            )
          );
        }
      } catch {
        reject(
          new ApiError(
            `Unexpected server response (HTTP ${xhr.status}).`,
            xhr.status || 500
          )
        );
      }
    };

    xhr.onerror = () => {
      reject(
        new ApiError(
          'Network error communicating with the DocuTrace Python API. Ensure the backend server is running.',
          0
        )
      );
    };

    xhr.ontimeout = () => {
      reject(
        new ApiError(
          'Analysis request timed out after 180 seconds.',
          408
        )
      );
    };

    const formData = new FormData();
    formData.append('file', file, file.name);
    xhr.send(formData);
  });
}

export async function downloadReport(
  reportId: string,
  format: 'json' | 'html' | 'pdf'
): Promise<void> {
  const res = await fetch(
    `${API_BASE}/reports/${encodeURIComponent(reportId)}/download?format=${format}`
  );

  if (!res.ok) {
    let message = `Could not download ${format.toUpperCase()} report (HTTP ${res.status}).`;
    try {
      const payload = await res.json();
      if (payload?.error) {
        message = payload.error;
      }
    } catch {
      // ignore non-JSON error bodies
    }
    throw new ApiError(message, res.status);
  }

  const blob = await res.blob();
  const disposition = res.headers.get('Content-Disposition') || '';
  const match = disposition.match(/filename="?([^";]+)"?/i);
  const filename = match?.[1] || `doctrace-report.${format}`;

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
