import axios from 'axios';

const DEV_FRONTEND_PORTS = new Set(['3000', '5173']);
const PROBE_PATH = '/api/dashboard/stats';
const PROBE_TIMEOUT_MS = 1200;

let backendInitPromise = null;
let resolvedBaseURL = null;

function normalizeBaseURL(baseURL) {
  if (!baseURL) return '';
  return baseURL.replace(/\/+$/, '');
}

function buildCandidateList() {
  const explicitBaseURL = normalizeBaseURL(import.meta.env.VITE_API_BASE_URL || '');
  const candidates = [];
  const seen = new Set();
  const addCandidate = (value) => {
    const normalized = normalizeBaseURL(value);
    if (seen.has(normalized)) return;
    seen.add(normalized);
    candidates.push(normalized);
  };

  const currentPort = window.location.port || '';
  const preferDirectPorts = DEV_FRONTEND_PORTS.has(currentPort);
  const currentHost = window.location.hostname || 'localhost';
  const fallbackHost = currentHost === 'localhost' ? '127.0.0.1' : 'localhost';

  if (explicitBaseURL) {
    addCandidate(explicitBaseURL);
  }

  if (preferDirectPorts) {
    for (let port = 5000; port <= 5010; port += 1) {
      addCandidate(`http://${currentHost}:${port}`);
      addCandidate(`http://${fallbackHost}:${port}`);
    }
    addCandidate('');
  } else {
    addCandidate('');
    for (let port = 5000; port <= 5010; port += 1) {
      addCandidate(`http://${currentHost}:${port}`);
      addCandidate(`http://${fallbackHost}:${port}`);
    }
  }

  return candidates;
}

async function probeCandidate(baseURL) {
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
  const url = `${normalizeBaseURL(baseURL)}${PROBE_PATH}`;

  try {
    const response = await fetch(url, {
      credentials: 'include',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });

    if (!response.ok) {
      return null;
    }

    const payload = await response.json();
    return payload?.success ? normalizeBaseURL(baseURL) : null;
  } catch {
    return null;
  } finally {
    window.clearTimeout(timeoutId);
  }
}

async function resolveBackendBaseURL(forceRefresh = false) {
  if (resolvedBaseURL !== null && !forceRefresh) {
    return resolvedBaseURL;
  }

  const candidates = buildCandidateList();
  for (const candidate of candidates) {
    const workingBaseURL = await probeCandidate(candidate);
    if (workingBaseURL !== null) {
      resolvedBaseURL = workingBaseURL;
      return resolvedBaseURL;
    }
  }

  resolvedBaseURL = '';
  return resolvedBaseURL;
}

export async function initApiClient(forceRefresh = false) {
  if (backendInitPromise && !forceRefresh) {
    return backendInitPromise;
  }

  backendInitPromise = (async () => {
    const baseURL = await resolveBackendBaseURL(forceRefresh);
    axios.defaults.baseURL = baseURL;
    axios.defaults.withCredentials = true;
    return baseURL;
  })();

  return backendInitPromise;
}

axios.interceptors.response.use(
  (response) => response,
  async (error) => {
    const requestConfig = error?.config;
    if (!requestConfig || requestConfig.__backendRetried || error?.response) {
      throw error;
    }

    requestConfig.__backendRetried = true;
    await initApiClient(true);
    return axios(requestConfig);
  }
);
