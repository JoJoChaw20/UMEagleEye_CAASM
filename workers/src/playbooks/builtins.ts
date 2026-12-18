/**
 * playbooks/builtins.ts — the verification playbooks that ship with UMEagleEye: one per kind of
 * advisory, chosen from the advisory's alert type. Each re-checks the device with the scan that
 * decides that alert, checks the problem is gone, waits for a person's approval, then closes.
 * A run copies these steps when it starts, so editing them never changes a run already going.
 */
import { recheckJobFor, type RecheckJob } from './logic'
import type { PlaybookDef, StepDef } from './types'

const WAIT: StepDef = { kind: 'wait_for_scan', name: 'Wait for the agent', purpose: 'Wait until the agent sends the new scan, for up to 2 hours.' }
const CHECK: StepDef = { kind: 'check_still_detected', name: 'Check the problem again', purpose: 'If the problem is still found, stop here and say so. Nothing is closed.' }
const APPROVE: StepDef = { kind: 'approval', name: 'Approve closing', purpose: 'The engineer checks the evidence and approves with their password and MFA code, or rejects with a reason.' }
const CLOSE: StepDef = { kind: 'close_advisory', name: 'Close the advisory', purpose: 'Resolve the open advisories of this alert, checked against the latest scan once more, and record it in the audit log.' }

const steps = (recheck: StepDef): StepDef[] => [recheck, WAIT, CHECK, APPROVE, CLOSE]

export const VERIFY_PACKAGE_CVE: PlaybookDef = {
  id: 'verify-package-cve',
  name: 'Verify package CVE fix',
  description: 'You upgraded the vulnerable package. The playbook asks the device\'s agent for a fresh software scan (SBOM), checks the CVE is gone, and closes the advisory after you approve.',
  targetTypes: ['advisory'],
  whenToRun: ['You upgraded or removed the package named in the advisory'],
  steps: steps({ kind: 'recheck', name: 'Request a fresh software scan (SBOM)', purpose: 'Queue a full SBOM on the agent installed on the device. A scan already on its way is reused.' }),
}

export const VERIFY_PORT_CLOSED: PlaybookDef = {
  id: 'verify-port-closed',
  name: 'Verify port is closed',
  description: 'You closed the port or turned off the service. The playbook asks an agent for an active scan of the device, checks the port is no longer open, and closes the advisory after you approve.',
  targetTypes: ['advisory'],
  whenToRun: ['You closed the port, firewalled it, or turned off the risky service'],
  steps: steps({ kind: 'recheck', name: 'Active scan of the device', purpose: 'Queue an active scan of the device by the agent the dashboard would choose. An exposure alert closes only when the agent reports that it checked the port (agent 2.6 or later).' }),
}

export const VERIFY_WINDOWS_PATCH: PlaybookDef = {
  id: 'verify-windows-patch',
  name: 'Verify Windows patch',
  description: 'You installed the missing Windows updates. The playbook asks the device\'s agent for a fresh inventory, checks the updates are now listed, and closes the advisory after you approve.',
  targetTypes: ['advisory'],
  whenToRun: ['You installed the missing Windows updates and restarted if needed'],
  steps: steps({ kind: 'recheck', name: 'Collect a fresh inventory', purpose: 'Queue an inventory on the agent installed on the device. A request already on its way is reused.' }),
}

export const BUILTIN_PLAYBOOKS: PlaybookDef[] = [VERIFY_PACKAGE_CVE, VERIFY_PORT_CLOSED, VERIFY_WINDOWS_PATCH]

const BY_JOB: Record<RecheckJob, PlaybookDef> = { sbom: VERIFY_PACKAGE_CVE, active: VERIFY_PORT_CLOSED, inventory: VERIFY_WINDOWS_PATCH }

/** The playbook that verifies an alert of this type, or null when a re-scan cannot verify it. */
export function playbookForAlertType(eventType: string): PlaybookDef | null {
  const job = recheckJobFor(eventType)
  return job ? BY_JOB[job] : null
}

export function findPlaybook(id: string): PlaybookDef | undefined {
  return BUILTIN_PLAYBOOKS.find(p => p.id === id)
}
