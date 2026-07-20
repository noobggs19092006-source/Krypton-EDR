// API client for Krypton Enterprise Dashboard
// In production, this would point to the actual API Gateway URL
const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:1420';

interface DashboardStats {
  protectedEndpoints: number;
  activeThreats: number;
  filesQuarantined: number;
  modelSyncRate: number;
  modelVersion: string;
  threatActivity: { time: string; threats: number }[];
  recentAlerts: { id: string; message: string; host: string; time: string; severity: string }[];
}

export async function fetchDashboardStats(): Promise<DashboardStats> {
  try {
    const res = await fetch(`${API_BASE}/api/v1/dashboard/stats`, {
      headers: { 'Authorization': `Bearer ${process.env.NEXT_PUBLIC_API_KEY || ''}` },
    });

    if (!res.ok) {
      throw new Error(`API error: ${res.status}`);
    }

    return await res.json();
  } catch (err) {
    console.warn('Failed to fetch from cloud API, using fallback data:', err);
    return getFallbackStats();
  }
}

function getFallbackStats(): DashboardStats {
  return {
    protectedEndpoints: 1,
    activeThreats: Math.floor(Math.random() * 10),
    filesQuarantined: Math.floor(Math.random() * 20),
    modelSyncRate: 100,
    modelVersion: 'v1.0.0-local',
    threatActivity: Array.from({ length: 7 }, (_, i) => ({
      time: `${String(i * 4).padStart(2, '0')}:00`,
      threats: Math.floor(Math.random() * 25),
    })),
    recentAlerts: [
      { id: '1', message: 'System running normally', host: 'localhost', time: 'Just now', severity: 'info' },
    ],
  };
}
