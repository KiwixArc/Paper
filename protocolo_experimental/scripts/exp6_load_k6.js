// exp6_load_k6.js — Prueba de carga HTTP concurrente (1..100 VUs) con k6
// Uso:
//   k6 run -e API_BASE=https://api.chaska.lat -e JWT=$env:CHASCA_JWT -e VERSION_ID=<UUID> -e VUS=50 exp6_load_k6.js

import http from 'k6/http';
import { check, sleep } from 'k6';

const VUS = Number(__ENV.VUS || 25);

export const options = {
  stages: [
    { duration: '15s', target: VUS }, // calentamiento
    { duration: '45s', target: VUS }, // estado estacionario
    { duration: '10s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<1500'],
  },
};

export default function () {
  const base = __ENV.API_BASE || 'http://127.0.0.1:8080';
  const jwt = __ENV.JWT;
  const versionId = __ENV.VERSION_ID;

  const res = http.get(`${base}/api/v1/document-versions/${versionId}/viewer-summary`, {
    headers: {
      Authorization: `Bearer ${jwt}`,
      Accept: 'application/json',
    },
  });

  check(res, {
    'HTTP 200': (r) => r.status === 200,
    'tiene embeddedSignatures': (r) => r.body && r.body.includes('embeddedSignatures'),
  });
  sleep(0.2);
}
