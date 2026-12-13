# AclForge

Active Directory ACL exploitation: BloodHound graph in, LDAP privilege
escalation out. AclForge finds a path between two principals, plans the
actions along it, executes them over LDAP, and can byte-exactly restore every
change it made.

> **Authorized testing only.** Use it solely against directories you own or
> are contracted to assess.

## How it works

1. Export BloodHound data as JSON (`ObjectIdentifier`, `Properties`, `Aces`).
2. AclForge builds the ACL graph and resolves start/target by SID, name or DN.
3. A path algorithm picks the cheapest chain (`dijkstra` by default, plus
   `shortest` and `allsimple`).
4. Each edge becomes a concrete step: `AddMember`, `Rbcd`, `Dcsync`,
   `GrantAcl`, `ForceChangePassword`, `ShadowCredentials`, or `Manual`.
5. With `--execute`, the steps run against LDAP; after each one the bind is
   refreshed (or switched to `--source-user`) so newly granted rights apply.
6. State lands in a JSON file; `--restore` undoes the changes.

## Path cost model

Same weights as the original tool:

| Right | Target | Cost |
|---|---|---|
| MemberOf | any | 0 |
| AddMember / GenericAll / GenericWrite / AllExtendedRights | Group | 1 |
| WriteDacl / Owns | Group | 2 |
| WriteOwner | Group | 3 |
| WriteDacl / Owns / WriteOwner / GenericAll / GenericWrite / ForceChangePassword / AllExtendedRights | User | 200 |
| WriteDacl | Domain | 1 |
| DCSync / GetChangesAll / AllExtendedRights | Domain | 0 |
| anything else | any | 10 |

## Features

- **Execution over LDAP**:
  - `AddMember` (group membership, including self-add).
  - `RBCD`: writes `msDS-AllowedToActOnBehalfOfOtherIdentity` on computers.
  - `DCSync`: grants the DS-Replication rights through the domain ACL.
  - `GrantAcl`: adds a full-control ACE (`WriteDacl`).
  - `ForceChangePassword`: writes `unicodePwd` over LDAPS/StartTLS.
  - `ShadowCredentials`: generates an RSA-2048 key, builds the
    `msDS-KeyCredentialLink` blob and saves the private key next to the state
    file.
- **Authentication**: simple bind, NTLM (`--ntlm`, `--hash` for
  pass-the-hash), Kerberos (`--kerberos`: TGT + LDAP service ticket +
  GSS-KRB5 SASL), implicit TLS and StartTLS.
- **Rebinding**: after every executed step the session is rebound (or switched
  to `--source-user`) to refresh group membership, mirroring the original.
- **Restore**: `--restore` reverts `member` values, binary attributes and
  security descriptors byte-exactly. `unicodePwd` is write-only, so password
  resets are reported as not restorable.
- **Algorithms**: `dijkstra` (weighted), `shortest` (BFS), `allsimple`
  (bounded enumeration with alternates listed).
- **Inspection**: `--dump-ldap DN [ATTR]` prints an attribute as hex, handy for
  checking the SD or key credentials after execution.
- **Non-AD directories**: a bind that has no `sAMAccountName`/`objectSid`
  (OpenLDAP, public test directories) still works for `--dump-ldap`; execution
  is refused because no SID can be granted rights.

## Usage

```
aclforge -f <bloodhound.json> -s <start> -d <target> [options]

  -f, --file <file>              BloodHound JSON export
  -s, --start <principal>        start (SID, name or DN); alias --from
  -d, --target <principal>       target (SID, name or DN); alias --to
      --from-type / --to-type    object-type filters (User/Group/Domain/Computer)
  -a, --algorithm <name>         dijkstra | shortest | allsimple
  -r, --restore <state.json>     undo a previous run

  --host <host> --port <n>       LDAP endpoint
  --ssl | --starttls             transport security
  --insecure                     accept invalid certificates
  -u/--username -p/--password    bind account
  --ntlm [--hash <NT_HEX>]       NTLM bind / pass-the-hash
  --kerberos                     Kerberos bind (UPN in -u)
  --source-user <user>           principal to switch to after step 1
  --source-password <pass>       password for that principal
  --base-dn <DN>                 search base
  --state <file>                 state file (default aclforge_state.json)
  --new-password <pass>          ForceChangePassword target password
  --execute | --dry-run          perform or only show the plan
  --dump-ldap <DN> [ATTR]        read one attribute as hex
  -v, --verbose
```

Examples:

```powershell
# Plan only
.\aclforge.exe -f bloodhound.json -s 'alice@corp.local' -d 'DOMAIN ADMINS@CORP.LOCAL'

# Enumerate alternatives
.\aclforge.exe -f bloodhound.json -s alice -d 'DOMAIN ADMINS' -a allsimple

# Execute and restore
.\aclforge.exe -f bloodhound.json -s 'alice@corp.local' -d 'DOMAIN ADMINS@CORP.LOCAL' `
  --host dc01.corp.local -u alice@corp.local -p 'Passw0rd!' --base-dn 'DC=CORP,DC=LOCAL' `
  --execute --state run.json

# Escalate through a group and refresh as the source account
.\aclforge.exe -f bloodhound.json -s alice -d WS01 --execute --state run.json `
  --host dc01.corp.local -u alice -p 'Passw0rd!' --source-user alice --source-password 'Passw0rd!' `
  --base-dn 'DC=CORP,DC=LOCAL'

.\aclforge.exe --restore run.json --host dc01.corp.local -u alice -p 'Passw0rd!' --base-dn 'DC=CORP,DC=LOCAL'
```

## Build

```powershell
.\build.ps1              # Windows (MSVC)
cargo build --release    # Linux / macOS
```

## Tests

```powershell
.\verify.ps1
```

The script starts a stateful mock LDAP server and a TLS terminator, then
verifies planning, AddMember/RBCD/DCSync/ACL-grant execution and byte-exact
restore, NTLM and password rebinds, ShadowCredentials, ForceChangePassword
over TLS, the precise Kerberos error without a KDC, and rebinding between
steps. Unit tests cover graph parsing, cost model, path algorithms, ACE
encoding and unicodePwd/KeyCredential shapes.

Live external check performed against `ldap.forumsys.com` (public OpenLDAP):
bound as `cn=read-only-admin,dc=example,dc=com`, read
`uid=tesla,dc=example,dc=com cn` and decoded `Nikola Tesla`.

## Mobile shell

`mobile/` contains a Tauri v2 + SolidJS front-end for Android and iOS. It
launches the engine with the selected options and streams its output; the
engine binary is not bundled into the APK, so it has to be placed next to the
app or pointed to via `ACLFORGE_BIN`.

## Differences from the original Python tool

- **Input**: JSON export instead of a live Neo4j connection. No database
  preparation, no `dijkstra-cypher`; everything runs offline and deterministic.
- **Output**: one JSON state file; restore is byte-exact for attributes that
  Windows writes back verbatim. The original stores the same data in a
  `.restore` file.
- **Execution**: AddMember/RBCD/DCSync/ACL grant are native LDAP rather than
  `ldap3` calls; NTLM/Kerberos/auth are built in.
- **Extra**: `ShadowCredentials` and `ForceChangePassword` are executable (the
  original leaves them manual), alternates are listed for `allsimple`, and
  `--dump-ldap` inspects attributes directly.
- **Not implemented**: live Neo4j queries, LM:NTLM hash pairs inside `-p`,
  and automated execution for exotic rights (kept as `Manual` with a reason).

## License

GPL-3.0-or-later.
