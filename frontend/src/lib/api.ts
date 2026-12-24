import axios, { AxiosError } from 'axios';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1';

const ACCESS_KEY = 'zg_access_token';
const REFRESH_KEY = 'zg_refresh_token';

export const tokenStore = {
  getAccess: () => localStorage.getItem(ACCESS_KEY),
  getRefresh: () => localStorage.getItem(REFRESH_KEY),
  set: (access: string, refresh: string) => {
    localStorage.setItem(ACCESS_KEY, access);
    localStorage.setItem(REFRESH_KEY, refresh);
  },
  clear: () => {
    localStorage.removeItem(ACCESS_KEY);
    localStorage.removeItem(REFRESH_KEY);
  },
};

export const API_TIMEOUT_MS = 15_000;

export const api = axios.create({
  baseURL: API_BASE,
  timeout: API_TIMEOUT_MS,
  headers: { 'Content-Type': 'application/json' },
});

export function isCanceledError(err: unknown): boolean {
  if (axios.isCancel(err)) return true;
  return axios.isAxiosError(err) && err.code === 'ERR_CANCELED';
}

api.interceptors.request.use((config) => {
  const token = tokenStore.getAccess();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

let refreshingPromise: Promise<string | null> | null = null;

api.interceptors.response.use(
  (response) => response,
  async (error: AxiosError) => {
    const original = error.config as (typeof error.config & { _retry?: boolean });
    if (error.response?.status === 401 && original && !original._retry && !original.url?.includes('/auth/login') && !original.url?.includes('/auth/refresh')) {
      original._retry = true;
      const refreshToken = tokenStore.getRefresh();
      if (!refreshToken) {
        tokenStore.clear();
        window.location.href = '/login';
        return Promise.reject(error);
      }
      if (!refreshingPromise) {
        refreshingPromise = axios
          .post(`${API_BASE}/auth/refresh`, { refreshToken })
          .then((res) => {
            tokenStore.set(res.data.accessToken, res.data.refreshToken);
            return res.data.accessToken as string;
          })
          .catch(() => {
            tokenStore.clear();
            window.location.href = '/login';
            return null;
          })
          .finally(() => {
            refreshingPromise = null;
          });
      }
      const newToken = await refreshingPromise;
      if (newToken) {
        original.headers = original.headers || {};
        original.headers.Authorization = `Bearer ${newToken}`;
        return api(original);
      }
    }
    return Promise.reject(error);
  }
);

export function getErrorMessage(err: unknown, fallback = 'Request failed'): string {
  if (isCanceledError(err)) {
    return 'Request canceled';
  }
  if (axios.isAxiosError(err)) {
    const status = err.response?.status;
    if (err.code === 'ECONNABORTED' || err.code === 'ETIMEDOUT' || /timeout/i.test(err.message || '')) {
      return 'Request timed out. Please check your connection and try again.';
    }
    if (err.code === 'ERR_NETWORK' || !err.response) {
      return 'Network error. Unable to reach ZeroGate. Please try again.';
    }
    if (status === 401) {
      return 'Your session has expired. Please sign in again.';
    }
    if (status === 403) {
      const data = err.response?.data as { message?: string } | undefined;
      return data?.message || 'You do not have permission to perform this action.';
    }
    if (status === 429) {
      const retryAfter = err.response?.headers?.['retry-after'];
      return retryAfter
        ? `Too many requests. Please wait ${retryAfter}s before retrying.`
        : 'Too many requests. Please try again shortly.';
    }
    if (status === 503) {
      return 'Service is temporarily unavailable. Please try again shortly.';
    }
    if (status && status >= 500) {
      return 'A server error occurred. Please try again later.';
    }
    const data = err.response?.data as { message?: string; fieldErrors?: Record<string, string> } | undefined;
    if (data?.fieldErrors && Object.keys(data.fieldErrors).length > 0) {
      return Object.entries(data.fieldErrors)
        .map(([k, v]) => `${k}: ${v}`)
        .join(', ');
    }
    if (data?.message) return data.message;
    return fallback;
  }
  if (err instanceof Error) return err.message;
  return fallback;
}
