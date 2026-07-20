// Mock API layer for Next.js standalone dashboard
// Replaces @tauri-apps/api invoke calls with simulated responses

export interface DashboardStats {
  threats_detected: number;
  quarantined: number;
  active_hunts: number;
  ml_engine: 'STUB' | 'ONNX' | 'TRAINING';
  threat_trend: Array<{ timestamp: number; count: number }>;
  severity_breakdown: { low: number; medium: number; high: number; critical: number };
  recent_threats: Array<{
    id: string;
    name: string;
    type: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    timestamp: number;
    file_path?: string;
  }>;
}

export interface AppConfig {
  cloud_enabled: boolean;
  enterprise_mode: boolean;
  detection_sensitivity: number;
  scan_frequency: number;
}

export interface WhitelistEntry {
  id: number;
  entity: string;
  entity_type: string;
}

export interface QueryResult {
  id: string;
  type: string;
  severity: string;
  details: Record<string, any>;
}

export interface HuntingQueryResponse {
  results: QueryResult[];
  row_count: number;
}

export interface Recommendation {
  id: string;
  name: string;
  description: string;
  status: 'passed' | 'failed';
}

export interface HardeningResponse {
  recommendations: Recommendation[];
}

// Mock data generators
const generateMockStats = (): DashboardStats => ({
  threats_detected: 68398,
  quarantined: 1247,
  active_hunts: 3,
  ml_engine: 'STUB',
  threat_trend: Array.from({ length: 24 }, (_, i) => ({
    timestamp: Date.now() - (23 - i) * 3600000,
    count: Math.floor(Math.random() * 3000) + 500
  })),
  severity_breakdown: {
    low: 45230,
    medium: 18920,
    high: 3890,
    critical: 358
  },
  recent_threats: Array.from({ length: 15 }, (_, i) => ({
    id: `threat-${i}`,
    name: ['Ransomware.Win32.LockBit', 'Trojan.PS1.PowerShell', 'Exploit.CVE-2024-1234', 'Miner.Linux.XMRig', 'Backdoor.Win32.CobaltStrike'][Math.floor(Math.random() * 5)],
    type: ['ransomware', 'trojan', 'exploit', 'miner', 'backdoor'][Math.floor(Math.random() * 5)],
    severity: ['critical', 'high', 'medium', 'low'][Math.floor(Math.random() * 4)] as any,
    timestamp: Date.now() - i * 300000,
    file_path: `C:\\Users\\Admin\\AppData\\Local\\Temp\\suspicious_${i}.exe`
  }))
});

const generateMockConfig = (): AppConfig => ({
  cloud_enabled: true,
  enterprise_mode: false,
  detection_sensitivity: 0.75,
  scan_frequency: 60
});

const generateMockWhitelist = (): WhitelistEntry[] => [
  { id: 1, entity: 'C:\\Windows\\System32\\notepad.exe', entity_type: 'File' },
  { id: 2, entity: 'chrome.exe', entity_type: 'Process' },
  { id: 3, entity: 'github.com', entity_type: 'Domain' }
];

const generateMockRecommendations = (): Recommendation[] => [
  { id: '1', name: 'Disable SMBv1', description: 'SMBv1 is deprecated and vulnerable to exploits like WannaCry', status: 'passed' },
  { id: '2', name: 'Enable Windows Defender Real-time Protection', description: 'Real-time protection should be enabled for continuous monitoring', status: 'passed' },
  { id: '3', name: 'Configure Firewall Rules', description: 'Block inbound connections on unused ports', status: 'failed' },
  { id: '4', name: 'Disable AutoRun for Removable Media', description: 'Prevent automatic execution of malware from USB drives', status: 'passed' },
  { id: '5', name: 'Enable BitLocker Drive Encryption', description: 'Encrypt system drive to protect data at rest', status: 'failed' },
  { id: '6', name: 'Configure Audit Policy', description: 'Enable security auditing for logon events and privilege use', status: 'passed' },
  { id: '7', name: 'Disable LLMNR & NBT-NS', description: 'Prevent name resolution poisoning attacks', status: 'failed' },
  { id: '8', name: 'Enforce Strong Password Policy', description: 'Minimum 12 characters, complexity requirements enabled', status: 'passed' }
];

// Simulate network delay
const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

// Mock API functions
export const api = {
  async getDashboardStats(): Promise<DashboardStats> {
    await delay(300);
    return generateMockStats();
  },

  async quickScan(): Promise<void> {
    await delay(1500);
    // Simulate scan completion
  },

  async loadConfig(): Promise<AppConfig> {
    await delay(200);
    return generateMockConfig();
  },

  async saveConfig(config: Partial<AppConfig>): Promise<void> {
    await delay(200);
    console.log('Config saved:', config);
  },

  async getWhitelist(): Promise<WhitelistEntry[]> {
    await delay(200);
    return generateMockWhitelist();
  },

  async addWhitelist(entity: string, entityType: string): Promise<void> {
    await delay(300);
    console.log('Added to whitelist:', entity, entityType);
  },

  async removeWhitelist(id: number): Promise<void> {
    await delay(200);
    console.log('Removed from whitelist:', id);
  },

  async executeHuntingQuery(query: string): Promise<HuntingQueryResponse> {
    await delay(500);
    
    // Generate mock results based on query
    const mockResults: QueryResult[] = Array.from({ length: Math.floor(Math.random() * 10) + 3 }, (_, i) => ({
      id: `result-${i}`,
      type: ['ransomware', 'trojan', 'exploit', 'miner', 'backdoor'][Math.floor(Math.random() * 5)],
      severity: ['critical', 'high', 'medium', 'low'][Math.floor(Math.random() * 4)],
      details: {
        threat_id: `THR-${Math.random().toString(36).substr(2, 9)}`,
        file_path: `C:\\Users\\${['Admin', 'User', 'System'][Math.floor(Math.random() * 3)]}\\AppData\\Local\\Temp\\file_${i}.exe`,
        process_name: ['powershell.exe', 'cmd.exe', 'wscript.exe', 'mshta.exe'][Math.floor(Math.random() * 4)],
        timestamp: new Date(Date.now() - Math.random() * 86400000).toISOString(),
        mitre_techniques: ['T1059', 'T1055', 'T1003'],
        indicators: {
          hash: 'sha256:' + Array(64).fill(0).map(() => Math.random().toString(16)[0]).join(''),
          ip: '192.168.1.' + Math.floor(Math.random() * 255),
          domain: 'malicious-' + Math.random().toString(36).substr(2, 8) + '.xyz'
        }
      }
    }));

    return {
      results: mockResults,
      row_count: mockResults.length
    };
  },

  async getHardeningRecommendations(): Promise<HardeningResponse> {
    await delay(300);
    return { recommendations: generateMockRecommendations() };
  }
};

// Type-safe invoke replacement
export async function invoke<T>(command: string, args?: any): Promise<T> {
  switch (command) {
    case 'get_dashboard_stats':
      return api.getDashboardStats() as Promise<T>;
    case 'quick_scan':
      return api.quickScan() as Promise<T>;
    case 'load_config':
      return api.loadConfig() as Promise<T>;
    case 'save_config':
      return api.saveConfig(args) as Promise<T>;
    case 'get_whitelist':
      return api.getWhitelist() as Promise<T>;
    case 'add_whitelist':
      return api.addWhitelist(args.entity, args.entityType) as Promise<T>;
    case 'remove_whitelist':
      return api.removeWhitelist(args.id) as Promise<T>;
    case 'execute_hunting_query':
      return api.executeHuntingQuery(args.query) as Promise<T>;
    case 'get_hardening_recommendations':
      return api.getHardeningRecommendations() as Promise<T>;
    default:
      console.warn(`Unknown invoke command: ${command}`);
      return Promise.reject(`Unknown command: ${command}`);
  }
}