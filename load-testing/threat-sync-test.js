import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate } from 'k6/metrics';

const errorRate = new Rate('errors');

export const options = {
  vus: 20,
  iterations: 100,
  thresholds: {
    errors: ['rate<0.05'],
    http_req_duration: ['p(95)<5000'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://localhost:3000/api';

export default function () {
  const payload = JSON.stringify({
    threats: Array.from({ length: 100 }, (_, i) => ({
      id: `threat-${__VU}-${__ITER}-${i}`,
      type: 'file',
      severity: Math.floor(Math.random() * 100),
      file_path: `C:\\test\\malware-${i}.exe`,
      description: 'Simulated threat payload',
      timestamp: new Date().toISOString(),
    })),
  });

  const res = http.post(`${BASE_URL}/threats/sync`, payload, {
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer test-token',
    },
    timeout: '30s',
  });

  errorRate.add(res.status !== 200);

  check(res, {
    'status is 200': (r) => r.status === 200,
    'response time < 5000ms': (r) => r.timings.duration < 5000,
  });

  sleep(0.5);
}
