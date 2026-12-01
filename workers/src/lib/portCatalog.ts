// One list of the ports UMEagleEye treats specially, for criticality (lib/criticalityV3.ts) and drift
// (lib/driftFacts.ts). The exposure rules keep their own reasons per port (lib/exposureRules.ts) and the
// risky-service names stay in lib/exposure.ts RISKY_PORTS, which this list builds on.
import { RISKY_PORTS } from './exposure'

/** Services attackers go for first: a reachable one raises importance (at most two count). */
export const HIGH_RISK_PORTS: Record<number, string> = { 21: 'FTP', 23: 'Telnet', 445: 'SMB', 1433: 'MSSQL', 3389: 'RDP', 4444: 'Metasploit', 5900: 'VNC' }

/** Databases (a reachable one says the asset holds data). */
export const DATABASE_PORTS = new Set([1433, 1521, 3306, 5432, 5984, 6379, 9200, 27017])

/** Services people open on purpose above 1024 (web, remote administration, file sharing). */
export const SERVICE_PORTS = new Set([1080, 1194, 1723, 2049, 2222, 3000, 3128, 4444, 5000, 5601, 5800, 5985, 5986, 8000, 8008,
  8080, 8081, 8443, 8888, 9000, 9090, 9443, 10000])

/** A well-known, risky or common service port (not an app's random one). */
export const isServicePort = (port: number): boolean => port < 1024 || port in RISKY_PORTS || SERVICE_PORTS.has(port)

export const KERBEROS = 88
export const LDAP = [389, 636]
