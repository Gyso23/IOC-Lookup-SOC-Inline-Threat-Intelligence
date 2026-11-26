/**
 * IOC Lookup — winevents.js
 * Offline reference of security-relevant Windows Event IDs (Security log, Sysmon,
 * PowerShell, RDP/Terminal Services). Used by the eventid detector popover and the
 * panel search. Plain script — attaches to window.
 *
 * Entry shape: { title, cat, desc }
 *   cat: Authentication | Account Management | Process | Object Access | Policy |
 *        Log Management | Network | Sysmon | PowerShell | Session | Privilege
 */
(function (global) {
  'use strict';

  const EVENTS = {
    // ---- Security log: authentication / logon ----
    '4624': { title: 'An account was successfully logged on', cat: 'Authentication', desc: 'A logon session was created. Check LogonType: 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 10 remote interactive (RDP). Noise-heavy — pair with source IP and account.' },
    '4625': { title: 'An account failed to log on', cat: 'Authentication', desc: 'Failed logon. Substatus codes matter: 0xC000006A bad password, 0xC0000064 unknown user, 0xC0000234 locked out. Bursts from one source IP = brute force or password spraying.' },
    '4634': { title: 'An account was logged off', cat: 'Authentication', desc: 'Logon session terminated. Mostly noise; useful for session-duration correlation.' },
    '4647': { title: 'User initiated logoff', cat: 'Authentication', desc: 'Interactive logoff initiated by the user (not a timeout or disconnect).' },
    '4648': { title: 'Logon using explicit credentials', cat: 'Authentication', desc: 'A process logged on using explicit credentials — e.g. RunAs, pass-the-hash style tooling, or lateral movement with stolen creds. High-value detection.' },
    '4672': { title: 'Special privileges assigned to new logon', cat: 'Privilege', desc: 'Admin-equivalent privileges (SeDebugPrivilege etc.) assigned at logon. Expected for admins; suspicious for service accounts or unusual workstations.' },
    '4768': { title: 'Kerberos TGT requested', cat: 'Authentication', desc: 'A Kerberos authentication ticket (TGT) was requested. Look for unusual encryption types (0x17 = RC4, downgrade) or requests for privileged accounts from odd hosts.' },
    '4769': { title: 'Kerberos service ticket requested', cat: 'Authentication', desc: 'A service ticket (TGS) was requested. Mass requests for many distinct services from one account = possible Kerberoasting.' },
    '4770': { title: 'Kerberos service ticket renewed', cat: 'Authentication', desc: 'TGS renewal. Generally benign.' },
    '4771': { title: 'Kerberos pre-authentication failed', cat: 'Authentication', desc: 'Kerberos pre-auth failure — typically bad password. Correlates with brute force when frequent; AS-REP roasting targets accounts with pre-auth disabled.' },
    '4776': { title: 'NTLM credential validation', cat: 'Authentication', desc: 'Account logon credential validation (NTLM). Failure bursts = brute force; watch legacy NTLMv1 usage.' },
    '4778': { title: 'Session reconnected', cat: 'Session', desc: 'An RDP/terminal session was reconnected to. Useful for tracking RDP lateral movement timelines.' },
    '4779': { title: 'Session disconnected', cat: 'Session', desc: 'An RDP/terminal session was disconnected (not logged off — session still exists).' },

    // ---- Security log: process / service ----
    '4688': { title: 'A new process has been created', cat: 'Process', desc: 'Process creation. The single most valuable hunting event — enable command-line auditing (4688 with cmdline) and watch for LOLBins: powershell -enc, certutil -urlcache, rundll32, mshta, wmic process call create.' },
    '4689': { title: 'A process has exited', cat: 'Process', desc: 'Process termination. Noise; useful for correlating process lifetimes.' },
    '4697': { title: 'A service was installed in the system', cat: 'Process', desc: 'New service installed — classic persistence. Check the binary path (System32 vs temp/AppData) and the installing account.' },
    '4698': { title: 'A scheduled task was created', cat: 'Process', desc: 'Scheduled task created — common persistence and lateral-movement primitive. Review task name, command, and creator.' },
    '4699': { title: 'A scheduled task was deleted', cat: 'Process', desc: 'Scheduled task removed. Normal admin activity, but attackers clean up too.' },
    '4702': { title: 'A scheduled task was updated', cat: 'Process', desc: 'Existing task modified. Compare against baseline — task hijacking is a quiet persistence method.' },

    // ---- Security log: account management ----
    '4720': { title: 'A user account was created', cat: 'Account Management', desc: 'New local or domain account created. Outside provisioning workflows, this is a persistence red flag — especially local admins on servers.' },
    '4722': { title: 'A user account was enabled', cat: 'Account Management', desc: 'A disabled account was re-enabled — check whether it is a dormant or default account (Guest, krbtgt never should be).' },
    '4723': { title: 'An attempt was made to change an account password', cat: 'Account Management', desc: 'Password change attempt. Expected volume is low; failures may indicate guessing.' },
    '4724': { title: 'An attempt was made to reset an account password', cat: 'Account Management', desc: 'Password reset by someone else (admin or attacker). Resets of privileged accounts by unexpected actors are critical.' },
    '4725': { title: 'A user account was disabled', cat: 'Account Management', desc: 'Account disabled. Can be anti-forensics or incident response — verify context.' },
    '4726': { title: 'A user account was deleted', cat: 'Account Management', desc: 'Account deleted. Outside lifecycle management, investigate.' },
    '4727': { title: 'A global group was created', cat: 'Account Management', desc: 'Global security group created in AD.' },
    '4728': { title: 'Member added to global group', cat: 'Account Management', desc: 'A member was added to a global security group. Critical when the target is Domain Admins or equivalent — verify authorization.' },
    '4732': { title: 'Member added to local group', cat: 'Account Management', desc: 'Member added to a local group. Addition to local Administrators on servers/workstations is a key lateral-movement and privilege signal.' },
    '4738': { title: 'A user account was changed', cat: 'Account Management', desc: 'Account attributes modified. Watch for password-never-expires flips and UAC flag manipulation.' },
    '4740': { title: 'A user account was locked out', cat: 'Account Management', desc: 'Lockout after failed logons. Source of the failures matters: user error vs spraying. Pulses across many accounts = password spray.' },
    '4756': { title: 'Member added to universal group', cat: 'Account Management', desc: 'Member added to a universal security group — includes Enterprise Admins; treat as critical.' },
    '4765': { title: 'SIDHistory added to account', cat: 'Account Management', desc: 'SIDHistory was added — legitimate in migrations, but a known stealthy privilege-injection technique. Rare; always investigate.' },

    // ---- Security log: object access / sensitive ops ----
    '4662': { title: 'An operation was performed on an object', cat: 'Object Access', desc: 'AD object access. The DCSync signature: replication rights (1131f6aa/1131f6ad GUIDs) used by a non-DC machine account. High fidelity when tuned.' },
    '4663': { title: 'An attempt was made to access an object', cat: 'Object Access', desc: 'File/registry object access per SACL. Very noisy — only meaningful with targeted auditing on sensitive paths.' },
    '4670': { title: 'Permissions on an object were changed', cat: 'Object Access', desc: 'ACL modified on an audited object. Watch sensitive shares and AD objects.' },
    '4657': { title: 'A registry value was modified', cat: 'Object Access', desc: 'Registry value change (requires SACL). Useful on Run keys and other persistence locations.' },
    '4673': { title: 'A privileged service was called', cat: 'Privilege', desc: 'Sensitive privilege use by a service. Noisy; baseline first.' },
    '4674': { title: 'Privileged object operation attempted', cat: 'Privilege', desc: 'Operation on a privileged object was attempted. Includes SeTcbPrivilege-style abuse indicators.' },

    // ---- Security log: policy / system integrity ----
    '1102': { title: 'The audit log was cleared', cat: 'Log Management', desc: 'Security event log cleared — major anti-forensics indicator. Always investigate: legitimate admin clearing is rare and usually change-controlled.' },
    '4719': { title: 'System audit policy was changed', cat: 'Policy', desc: 'Audit policy modified. Attackers disable logging categories before acting; compare against baseline.' },
    '4739': { title: 'Domain policy was changed', cat: 'Policy', desc: 'Domain policy modified — password policy, lockout policy, Kerberos policy. Verify via change control.' },
    '4616': { title: 'The system time was changed', cat: 'Policy', desc: 'System time changed. Can break Kerberos and timeline analysis; occasionally anti-forensics.' },
    '4907': { title: 'Auditing settings on object were changed', cat: 'Policy', desc: 'SACL modified on an object — attackers remove auditing before accessing sensitive resources.' },
    '4764': { title: 'Group type change', cat: 'Account Management', desc: 'A group type was changed (e.g. distribution to security).' },
    '4798': { title: 'User local group membership enumerated', cat: 'Account Management', desc: 'Local group membership enumerated — reconnaissance behavior when abnormal accounts do it broadly.' },
    '4799': { title: 'Security-enabled local group membership enumerated', cat: 'Account Management', desc: 'Local security group enumeration. BloodHound-style collection generates these in bulk across hosts.' },

    // ---- Network shares / firewall / filtering platform ----
    '5140': { title: 'A network share object was accessed', cat: 'Network', desc: 'Share access (e.g. ADMIN$, IPC$). Remote IPC$/ADMIN$ from workstations = lateral movement (psexec, wmi, smbexec).' },
    '5145': { title: 'Network share object checked for access', cat: 'Network', desc: 'Detailed share access with the file accessed. High volume — target ADMIN$/print$ and sensitive shares.' },
    '5152': { title: 'Filtering platform packet drop', cat: 'Network', desc: 'Windows Filtering Platform dropped a packet. Volume noise; useful when hunting blocked C2 callbacks.' },
    '5156': { title: 'Filtering platform connection permitted', cat: 'Network', desc: 'WFP connection allowed. Extremely noisy — rarely collected except on critical assets.' },
    '5157': { title: 'Filtering platform connection blocked', cat: 'Network', desc: 'WFP blocked a connection. Correlates with firewall-denied egress — sometimes the only C2 signal.' },
    '4946': { title: 'Windows Firewall rule added', cat: 'Policy', desc: 'Firewall exception created — attackers open ports for C2 or lateral tooling.' },
    '4947': { title: 'Windows Firewall rule modified', cat: 'Policy', desc: 'Firewall rule modified. Review what changed.' },
    '4948': { title: 'Windows Firewall rule deleted', cat: 'Policy', desc: 'Firewall rule removed. Can precede blocking evasion.' },

    // ---- RDP / terminal services ----
    '21': { title: 'RDP logon (TerminalServices-LocalSessionManager)', cat: 'Session', desc: 'Local session manager logon — appears for RDP and console. Pair with Security 4624 type 10.' },
    '23': { title: 'RDP logoff (LocalSessionManager)', cat: 'Session', desc: 'Session logged off.' },
    '24': { title: 'RDP session disconnected (LocalSessionManager)', cat: 'Session', desc: 'Session disconnected — still resident.' },
    '25': { title: 'RDP session reconnection (LocalSessionManager)', cat: 'Session', desc: 'Session reconnected.' },
    '1149': { title: 'RDP connection initiated (RemoteConnectionManager)', cat: 'Session', desc: 'User successfully connected via RDP — includes source IP. Strong lateral-movement artifact.' },
    '131': { title: 'RDP connection attempt (RemoteConnectionManager)', cat: 'Session', desc: 'Incoming RDP connection accepted by the server listener.' },

  };

  // Sysmon IDs get their own prefixed namespace in the map as 'sys<N>' to avoid
  // collisions with tiny Security-log numbers.
  const SYSMON = {
    1: ['Process creation', 'Full process lineage with hashes and command line. Cornerstone hunting event — same value as 4688-with-cmdline plus integrity metadata.'],
    2: ['File creation time changed', 'Timestamp tampering (timestomping). Files rarely change creation time legitimately.'],
    3: ['Network connection', 'Process-to-network mapping: which binary connected where. Core C2 detection — baseline browsers and update services first.'],
    4: ['Sysmon service state changed', 'Sysmon started/stopped. Stop events = defense tampering.'],
    5: ['Process terminated', 'Process exit with GUID correlation.'],
    6: ['Driver loaded', 'Kernel driver load — rare and sensitive. Unsigned or temp-path drivers are critical.'],
    7: ['Image loaded (DLL)', 'DLL/module loads per process. Very noisy — use for targeted hunts (unsigned DLLs in Office processes).'],
    8: ['CreateRemoteThread', 'Thread created in another process — injection primitive used by nearly all malware families.'],
    9: ['RawAccessRead', 'Raw disk-sector read bypassing the filesystem — credential theft / anti-forensics indicator.'],
    10: ['ProcessAccess', 'A process opened another process memory. LSASS access (0x1010/0x1FFFFF) by non-system binaries = credential dumping.'],
    11: ['FileCreate', 'File creation with paths. Great for dropped payloads in user-writable locations.'],
    12: ['Registry object create/delete', 'Registry key creation and deletion.'],
    13: ['Registry value set', 'Registry value modification — Run keys, services, IFEO debuggers = persistence.'],
    14: ['Registry object renamed', 'Registry key/value rename.'],
    15: ['FileCreateStreamHash', 'Alternate data stream created — downloaded payloads (MOTW) and hidden data.'],
    16: ['Sysmon config change', 'Sysmon configuration updated. Tamper indicator if unexpected.'],
    17: ['Pipe created', 'Named pipe creation — C2 channels (Cobalt Strike default pipes) and tooling.'],
    18: ['Pipe connected', 'Named pipe connection.'],
    19: ['WMI filter activity', 'WMI event filter creation — fileless persistence component.'],
    20: ['WMI consumer activity', 'WMI event consumer registration — fileless persistence component.'],
    21: ['WMI consumer-to-filter binding', 'WMI binding — completes the persistence triad; treat any of 19-21 as suspicious off-baseline.'],
    22: ['DNS query', 'Per-process DNS resolution — which process resolved which name. Direct C2 domain attribution.'],
    23: ['FileDelete', 'File deletion (archived). Attackers cleaning tools and logs.'],
    24: ['Clipboard change', 'Clipboard contents captured — sensitive-data exposure; rarely enabled in production.'],
    25: ['Process tampering', 'Process hollowing / image replacement detected. High fidelity — always investigate.'],
    26: ['FileDeleteLogged', 'File deletion logged (not archived).'],
  };

  const BY_ID = {};
  for (const [id, e] of Object.entries(EVENTS)) {
    if (e) BY_ID[id] = e;
  }
  for (const [n, arr] of Object.entries(SYSMON)) {
    BY_ID['sys' + n] = { title: arr[0], cat: 'Sysmon', desc: arr[1], sysmon: n };
  }

  // category faceting for search quality
  const CATEGORY_HINTS = {
    authentication: ['4624', '4625', '4634', '4647', '4648', '4768', '4769', '4771', '4776'],
    logon: ['4624', '4625', '4648', '4778', '4779'],
    kerberos: ['4768', '4769', '4770', '4771'],
    persistence: ['4697', '4698', '4720', 'sys13', 'sys19', 'sys20', 'sys21'],
    lateral: ['4648', '5140', '1149', 'sys3'],
    'lateral movement': ['4648', '5140', '1149', 'sys3'],
    process: ['4688', '4689', 'sys1', 'sys5'],
    dns: ['sys22'],
    injection: ['sys8', 'sys10', 'sys25'],
    credential: ['4662', 'sys10', '5379'],
    brute: ['4625', '4771', '4776', '4740'],
    rdp: ['4778', '4779', '21', '23', '24', '25', '1149', '131'],
    defense: ['1102', '4719', 'sys4', 'sys16'],
    logs: ['1102', 'sys23'],
  };
  // extra loose entries kept in main map
  BY_ID['5379'] = { title: 'Credential Manager credentials read', cat: 'Authentication', desc: 'Vault/DPAPI credentials were read. Bulk reads by user processes = credential theft tooling.' };

  function lookup(query) {
    const q = String(query).trim().toLowerCase().replace(/^sysmon\s*/, 'sys');
    return BY_ID[q] || null;
  }

  function search(text, limit) {
    const q = String(text || '').trim().toLowerCase();
    if (!q) return [];
    const out = new Map();
    // direct id hit first
    const direct = lookup(q);
    if (direct) out.set(q.replace(/^sysmon\s*/, 'sys'), direct);
    // category hints
    for (const [hint, ids] of Object.entries(CATEGORY_HINTS)) {
      if (hint.includes(q) || q.includes(hint)) {
        for (const id of ids) if (BY_ID[id]) out.set(id, BY_ID[id]);
      }
    }
    // text scan
    for (const [id, e] of Object.entries(BY_ID)) {
      if (out.size >= (limit || 12)) break;
      const hay = (e.title + ' ' + e.desc + ' ' + e.cat).toLowerCase();
      if (hay.includes(q) || id === q) out.set(id, e);
    }
    return [...out.entries()].slice(0, limit || 12).map(([id, e]) => ({ id, ...e }));
  }

  global.WinEvents = { lookup, search, BY_ID };
})(typeof window !== 'undefined' ? window : globalThis);
