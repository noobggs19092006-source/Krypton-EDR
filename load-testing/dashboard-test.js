import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const errorRate = new Rate('errors');
const dashboardTrend = new Trend('dashboard_duration');

export const options = {
  vus: 50,
  duration: '30s',
  thresholds: {
    errors: ['rate<0.01'],
    dashboard_duration: ['p(95)<2000'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://localhost:3000/api';

export function setup() {
  return {
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer test-token',
    },
    timeout: '10s',
  };
}

export default function (config) {
  const endpoints = [
    `${BASE_URL}/dashboard/stats`,
    `${BASE_URL}/dashboard/metrics`,
    `${BASE_URL}/dashboard/threats`,
    `${BASE_URL}/dashboard/health`,
  ];

  for (const url of endpoints) {
    const res = http.get(url, {
      headers: config.headers,
      timeout: config.timeout,
    });

    dashboardTrend.add(res.timings.duration);
    errorRate.add(res.status !== 200);

    check(res, {
      'status is 200': (r) => r.status === 200,
      'response time < 2000ms': (r) => res.timings.duration < 2000,
    });

    sleep(1);
  }
}
