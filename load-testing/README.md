# Krypton Load Testing

## Prerequisites

Install [k6](https://k6.io/docs/getting-started/installation/).

## Running Tests

### Dashboard Load Test
Simulates 50 concurrent users hitting dashboard endpoints over 30 seconds:
```bash
k6 run dashboard-test.js
```

Specify a custom API base URL:
```bash
k6 run -e BASE_URL=http://localhost:4000/api dashboard-test.js
```

### Threat Sync Test
Posts 100 threats per iteration with 20 concurrent virtual users:
```bash
k6 run threat-sync-test.js
```

## Thresholds

| Test              | Metric              | Threshold    |
|-------------------|---------------------|-------------|
| Dashboard         | p95 response time   | < 2000 ms   |
| Dashboard         | Error rate          | < 1%        |
| Threat Sync       | p95 response time   | < 5000 ms   |
| Threat Sync       | Error rate          | < 5%        |
