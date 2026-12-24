import axios, { AxiosError, AxiosHeaders } from 'axios';
import { describe, expect, it } from 'vitest';
import { API_TIMEOUT_MS, api, getErrorMessage, isCanceledError } from '../lib/api';

function makeAxiosError(params: {
  code?: string;
  message?: string;
  status?: number;
  data?: unknown;
  headers?: Record<string, string>;
}): AxiosError {
  const err = new AxiosError(
    params.message ?? 'Request failed',
    params.code,
    undefined,
    {},
    params.status
      ? {
          status: params.status,
          statusText: '',
          headers: new AxiosHeaders(params.headers ?? {}),
          config: { headers: new AxiosHeaders() },
          data: params.data ?? {},
        }
      : undefined
  );
  return err;
}

describe('API client resilience', () => {
  it('configures an explicit 15s request timeout', () => {
    expect(API_TIMEOUT_MS).toBe(15_000);
    expect(api.defaults.timeout).toBe(15_000);
  });

  it('distinguishes timeout, network failure, and cancellation', () => {
    expect(getErrorMessage(makeAxiosError({ code: 'ECONNABORTED', message: 'timeout of 15000ms exceeded' })))
      .toBe('Request timed out. Please check your connection and try again.');

    expect(getErrorMessage(makeAxiosError({ code: 'ERR_NETWORK', message: 'Network Error' })))
      .toBe('Network error. Unable to reach ZeroGate. Please try again.');

    const controller = new AbortController();
    controller.abort();
    const cancelErr = new axios.CanceledError('canceled');
    expect(isCanceledError(cancelErr)).toBe(true);
    expect(getErrorMessage(cancelErr)).toBe('Request canceled');
  });

  it('distinguishes 401, 403, 429, 503, and 500 without leaking backend internals', () => {
    expect(getErrorMessage(makeAxiosError({ status: 401, data: { message: 'JWT expired detail' } })))
      .toBe('Your session has expired. Please sign in again.');

    expect(getErrorMessage(makeAxiosError({ status: 403, data: { message: 'Platform administrator role required' } })))
      .toBe('Platform administrator role required');

    expect(getErrorMessage(makeAxiosError({ status: 429, headers: { 'retry-after': '30' } })))
      .toBe('Too many requests. Please wait 30s before retrying.');

    const unavailable = getErrorMessage(
      makeAxiosError({ status: 503, data: { message: 'RedisSystemException: OOM 10.0.0.99' } })
    );
    expect(unavailable).toBe('Service is temporarily unavailable. Please try again shortly.');
    expect(unavailable).not.toContain('Redis');
    expect(unavailable).not.toContain('10.0.0.99');

    const serverErr = getErrorMessage(
      makeAxiosError({ status: 500, data: { message: 'NullPointerException at com.zerogate.Foo:42' } })
    );
    expect(serverErr).toBe('A server error occurred. Please try again later.');
    expect(serverErr).not.toContain('NullPointerException');
  });

  it('formats 400 fieldErrors cleanly', () => {
    const err = makeAxiosError({
      status: 400,
      data: { fieldErrors: { email: 'must be valid', name: 'must not be blank' } },
    });
    expect(getErrorMessage(err)).toBe('email: must be valid, name: must not be blank');
  });
});
