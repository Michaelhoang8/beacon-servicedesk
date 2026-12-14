<p align="center"><img src="docs/media/banner.png" alt="Beacon: an IT service desk that does the routine work itself"></p>

<p align="center">
  <a href="../../actions/workflows/ci.yml"><img src="../../actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Active%20Directory-real%20DC%20in%20tests-22d3a6" alt="AD">
  <img src="https://img.shields.io/badge/ITIL-priority%20%C2%B7%20SLA%20%C2%B7%20catalog-7c5cff" alt="ITIL">
  <img src="https://img.shields.io/badge/PowerShell-7%20%C2%B7%20Pester-3ad1ff" alt="PowerShell">
</p>

## What is this?

Every company's IT team spends hours on the same jobs. Someone is locked out. A new hire needs an account. A person who left still has access. Someone needs a software licence approved.

**Beacon is a service desk that does that routine work itself.** Staff ask for help in a friendly portal. If it's something routine, Beacon does it: it gets the right approval, makes the change in **Active Directory** (the system that holds every user account and permission), and closes the ticket. Anything that needs a human lands in a queue that the IT team works from, ordered by urgency, with countdowns to the promised response time.

It runs against a **real Active Directory domain controller**, a lab domain for a fictional 25-person Calgary engineering firm, Prairie Ridge Engineering. Accounts really get created, locked out, unlocked and disabled.

### See it run

<p align="center"><img src="docs/media/demo.webp" alt="Demo: an employee unlocks himself, a manager requests a new hire, IT approves and the account appears in Active Directory" width="100%"></p>
<p align="center"><sub>Real recording of the running system (sped up 1.4×). <a href="docs/media/demo.mp4">MP4 version</a>.</sub></p>

| Step | What happens | Why it matters |
|---|---|---|
| 1 | The **service desk overview**: open tickets, SLA performance, how much work was fully automated | The view an IT lead checks first thing in the morning |
| 2 | Kai (field tech) types *"I'm locked out"* into the portal. Beacon notices his account **really is locked** after 5 wrong passwords and offers a one-click unlock. Three steps later it's done, with no ticket queue | The most common helpdesk call, gone |
| 3 | A manager requests a **new hire** through a form | Instead of an email chain |
| 4 | IT watches the workflow: **approval → create AD account → role-based groups → laptop task → notify manager** | Every new person in a department gets exactly the same access |
| 5 | The new account appears in the **directory** in the right department folder, with 6 groups and a temporary password that must be changed at first sign-in | It's a real AD account, not a mock-up |
| 6 | The **ticket queue** is sorted by priority with SLA countdown rings. A P1 security incident shows the matching knowledge articles | Classic ITIL ticket handling |
| 7 | **AD hygiene** and **device compliance** checks | Finds leavers who kept access, risky passwords and unpatched laptops |

<table>
<tr><td><img src="docs/media/console-automations.png" alt="Workflow pipelines"></td><td><img src="docs/media/portal-locked.png" alt="Self-service unlock"></td></tr>
<tr><td align="center"><sub>Workflows running against Active Directory, step by step</sub></td><td align="center"><sub>Self-service portal: live triage and a one-click unlock</sub></td></tr>
<tr><td><img src="docs/media/console-ticket.png" alt="Ticket drawer"></td><td><img src="docs/media/console-hygiene.png" alt="AD hygiene"></td></tr>
<tr><td align="center"><sub>Ticket with SLA bar, knowledge suggestions and timeline</sub></td><td align="center"><sub>AD hygiene: a disabled leaver who kept access to finance</sub></td></tr>
</table>

## Identity and access management

Beacon also covers the rest of the identity job. People sign in with their AD account, cloud apps follow AD automatically, and managers regularly confirm who should keep sensitive access.

**Single sign-on with MFA (Keycloak).** Sign-in to Beacon goes through Keycloak, an open-source identity provider, which is connected to the same Active Directory.
- **You sign in with your AD password, and AD's rules still apply.** Five wrong passwords lock the AD account. Someone disabled in AD can't sign in.
- **Members of the `MFA-Enforced` AD group must also use an authenticator app (TOTP).** The first time they sign in, they're asked to set one up.
- **Beacon uses the standard OpenID Connect sign-in flow** (authorization code with PKCE). It checks every ID token's signature, issuer, audience, expiry and nonce.
- **Roles come from AD groups.** Members of `GG-IT` get the agent console; everyone else gets the portal.
- **People can only act as themselves.** Nobody can approve or review "as" somebody else. Agents may log a ticket for a caller, but can't approve for them.
- **The connection to AD is verified.** The DC's LDAPS certificate is issued by a lab certificate authority, and both Keycloak and Beacon check it, instead of skipping certificate checks.

<p align="center"><img src="docs/media/sso-login.png" alt="Keycloak sign-in page styled like Beacon" width="46%"> <img src="docs/media/sso-totp.png" alt="First sign-in: set up an authenticator app" width="40%"></p>

**Cloud app provisioning (SCIM 2.0).** Fieldbook is a stand-in for a cloud app the firm pays for (crew timesheets). Like Slack or Zoom, it accepts SCIM 2.0, the standard way an identity system creates and switches off accounts in apps.
- **Being in the `APP-Fieldbook` AD group is what gives someone an account.** Beacon's joiner, mover and leaver workflows keep Fieldbook in step with AD:
  - new hires get an account and the right crew;
  - movers change crews;
  - leavers are deactivated, not deleted, so their timesheets survive.
- **A reconcile finds and fixes drift between AD and the app** in both directions.
- **Fieldbook implements the SCIM spec properly.** That includes filtering, paging, PATCH (including the way Microsoft Entra ID sends it), ETags with `If-Match`, uniqueness errors and bearer-token auth.

<p align="center"><img src="docs/media/fieldbook.png" alt="Fieldbook's admin page: crew members created and deactivated over SCIM, with the provisioning log" width="90%"></p>

**Access reviews.** Every quarter, auditors want proof that someone confirmed who holds sensitive access.
- **A review campaign snapshots the members of sensitive groups.** Each membership goes to the group's owner, or else the person's manager, and never to the person themselves.
- **Reviewers keep or revoke each one.** A revoke needs a reason.
- **Closing the campaign removes the revoked access** in AD and in cloud apps.
- **Unreviewed access can be revoked or flagged.** Closing can optionally revoke anything nobody reviewed; otherwise it's left in place and flagged.
- **There's a record for the auditors.** Closing logs everything on a ticket and produces a CSV.

CI proves all of this in a browser. It brings up the whole stack with Docker Compose (DC, Keycloak, Fieldbook, PostgreSQL, Beacon) and signs in as an IT agent, entering the TOTP code generated from the enrolment page. It then checks four things:
- a non-IT employee is kept out of the console;
- a disabled AD account is refused;
- signing out ends the session;
- Fieldbook ends up matching AD after a reconcile.

## Microsoft 365, Entra ID and Intune

Most companies run Active Directory *and* Microsoft 365. Beacon connects to a real Microsoft 365 tenant (a lab tenant on a Business Premium trial) so onboarding and offboarding reach the cloud too.
- **Joiners get a cloud account and a licence.** Beacon creates the Entra ID account and adds it to a licensing group. Entra ID's group-based licensing then hands out Microsoft 365 Business Premium, which took about 30 seconds in the live run.
- **Movers get updated.** Title, department and manager follow AD.
- **Leavers are switched off the same day.** Beacon disables the account, signs it out of every session, and removes it from the licensing group, which frees the licence.
- **Running it again changes nothing.** Every sync is a reconcile, so repeating it is safe.

<p align="center"><img src="docs/media/m365-console.png" alt="Beacon's Microsoft 365 page: licences, four Conditional Access rules in report-only, two Intune compliance policies, and a timeline of a live joiner-to-leaver run" width="100%"></p>

**Security settings live in the repo, not in someone's head** (`deploy/m365/`).
- **Conditional Access (sign-in rules):** require MFA for everyone, block old sign-in protocols that can't do MFA, block sign-ins from outside Canada, and require admins to use a compliant device plus MFA.
- **Intune compliance:** Windows laptops need BitLocker, Secure Boot, Defender, a firewall and a current Windows 11. Work iPhones need a passcode and must not be jailbroken. Both policies apply to everyone in the licensing group.
- **`plan` shows what would change and `apply` makes it so,** the same way Terraform works.
- **Nothing locks anyone out by mistake.**
  - Sign-in rules go in as **report-only** unless enforcement is asked for, so they log what they would have blocked without blocking it.
  - Every rule skips an emergency-access group.

<p align="center"><img src="docs/media/entra-conditional-access.png" alt="Entra admin center: the four Beacon Conditional Access policies, in report-only" width="49%"> <img src="docs/media/intune-compliance.png" alt="Intune admin center: the Windows and iOS compliance policies Beacon created" width="49%"></p>

**No passwords or secrets anywhere.** The [Microsoft 365 workflow](.github/workflows/m365.yml) runs from GitHub Actions. GitHub's own short-lived token is swapped for a Microsoft Graph token through a *federated credential*, which trusts only this repo's `m365-lab` environment, and only on `main`. A recorded live run (the timeline above) ships with the app, so the page works without a tenant.

## How it fits together

<p align="center"><img src="docs/media/arch.png" alt="Architecture"></p>

## For IT people: what's actually implemented

<details open>
<summary><b>Active Directory automation (LDAPS, least privilege)</b></summary>

- A **Samba AD domain controller** (`deploy/dc/setup-dc.sh`) provisions `prairieridge.lan` with a password policy: complexity, 12+ characters, **lockout after 5 bad passwords for 15 minutes**.
- Beacon never uses Domain Admin. It binds as **`svc-beacon`**, which has **delegated control of `OU=Prairie Ridge` only**. A test proves it can't add anyone to *Domain Admins*.
- OU design: `Users/<Department>`, `Groups`, `Workstations`, `Disabled Users`, `Service Accounts`.
- Operations: create users with a unique `sAMAccountName` and UPN in the right department OU, set the manager, set a random temporary password with **"must change at next logon"** (`pwdLastSet=0`), group membership, password reset, **unlock** (`lockoutTime`), enable/disable (`userAccountControl`) and moving leavers to `Disabled Users`.
- Lockouts and logons are real: the tests sign in with wrong passwords until AD locks the account, then check that even the right password is refused until it's unlocked.
- **Role-based access**: each department has a standard group set (`org.yaml`), covering file shares, app licences, VPN and the MFA-enforcement group.
- **Hygiene report**: disabled accounts still in groups, lockouts, passwords that never expire, stale or never-used accounts, missing managers, and privileged group membership.
</details>

<details>
<summary><b>ITIL service management</b></summary>

- Incidents, requests and tasks, numbered `INC…`, `REQ…`, `TASK…`.
- **Priority = impact × urgency** (ITIL matrix), with **SLA targets per priority** for first response and resolution. The clock **pauses while a ticket is on hold**.
- **Auto-triage**: the wording picks the category, the team and sometimes the priority. A phishing report is raised to P1 and goes to Security.
- **Knowledge base** suggestions on tickets and live in the portal as people type.
- Full timeline per ticket: public replies, internal notes, state changes, automation steps and emails sent.
- Dashboard: volume, categories, SLA met %, mean time to resolve, and the **zero-touch rate** (requests completed with no human task).
</details>

<details>
<summary><b>Low-code workflows (the ServiceNow Flow Designer idea)</b></summary>

Catalog items are YAML files in `src/beacon/catalog/`: a form plus a list of steps. A new automation needs no code:

```yaml
steps:
  - id: approve
    type: approval
    approver: "{{ org.group_owners.get(group, requester_manager) }}"
  - id: grant
    type: ad.add_groups
    with: {user: "{{ requester }}", groups: ["{{ group }}"]}
```

Step types: `approval`, `task` (opens a TASK for a team and waits), `notify`, and `ad.create_user / add_groups / remove_groups / disable / enable / move / set / reset_password / unlock / check`. Steps can be conditional (`when:`). Approvals go to the right person: the manager, the HR lead, or the **owner of the resource**. Only that person can decide. Rejections cancel the request. If an automated step fails, the request goes to the Service Desk queue with the error instead of failing silently.

Six items ship with the project: **onboarding, offboarding, app or folder access, self-service unlock, password reset, software request**.

Temporary passwords are **never stored**. They're held in memory, handed to the requester (or the new hire's manager) once, then discarded.
</details>

<details>
<summary><b>PowerShell module (sysadmin tooling)</b></summary>

`powershell/Beacon` is a PowerShell 7 module with approved verbs, `-WhatIf` support and pipeline input:

```powershell
Import-Module ./powershell/Beacon
Connect-Beacon -Uri http://localhost:8000 -ApiKey $env:BEACON_API_KEY

Invoke-BeaconOnboarding -Path .\new-hires.csv -RequestedBy bcastillo -WhatIf   # validates every row first, all-or-nothing
Get-BeaconAdHealth -Severity high, medium
Get-BeaconApproval -Approver dpatel | Approve-BeaconRequest
Send-BeaconInventory -AssignedTo nhaddad    # hardware, OS, disk, BitLocker, Defender (Windows) or the Linux equivalents
Get-BeaconDevice -NonCompliant
```

**Pester** tests cover the CSV validation with mocked API calls. In CI they also run live against Beacon and the domain controller.
</details>

## Run it

**Docker** (domain controller, Keycloak, Fieldbook, PostgreSQL, Beacon):

```bash
docker compose up --build
# Agent console:    http://localhost:8000          sign in as nhaddad (IT)
# Employee portal:  http://localhost:8000/portal   sign in as e.g. glam
#   lab password for every staff account: Welcome-to-PR-2026!  (you'll set up an authenticator app on first sign-in)
# Fieldbook:        http://localhost:8100
```

Without the `OIDC_*` settings (the non-Docker setup below), Beacon runs in lab mode, where you pick who you are in the top-right.

**Without Docker** (Ubuntu, root, `apt install samba winbind`):

```bash
scripts/dev-dc.sh                       # provisions and starts the lab DC
export AD_BIND_PASSWORD='Lab-Svc-Beacon-2026!'
pip install -e ".[dev]"
beacon-seed demo && beacon
```

## Testing

- `pytest` runs **90 tests**, including Microsoft 365 rules against a stand-in for Microsoft Graph (licences, report-only by default, the emergency-access exclusion, throttling), including SCIM protocol and joiner/mover/leaver tests, access reviews against the real DC, and sign-in tests against a stand-in identity provider that try forged, replayed and expired tokens. The original suite also runs against the **real domain controller**: least privilege, lockout and unlock, real sign-ins, onboarding through offboarding over HTTP, owner approvals and journaled agent actions.
- **Pester** tests the PowerShell module.
- CI (GitHub Actions) provisions a Samba AD DC on the runner, runs both suites against it with PostgreSQL, brings up the **Docker Compose** stack and performs a self-service unlock against the containerised DC, and scans images and configs with **Trivy**.

## Honest scope

- The domain is a **lab** (Samba AD, which speaks the same LDAP/Kerberos protocols as Windows AD), and the company and its people are fictional.
- **Not covered:** Entra ID, Microsoft 365, Intune and Group Policy objects. Email delivery isn't covered either: notifications go to an outbox shown on the ticket.
- **Keycloak runs in development mode over plain HTTP on localhost.** The client secret, session secret and SCIM token in `docker-compose.yml` are lab defaults. A real deployment would use HTTPS and a secrets store.
- **Microsoft 365 is a lab tenant on a 30-day trial.**
  - Accounts are created through Microsoft Graph. A real hybrid company would usually sync them with Entra Connect.
  - No real devices are enrolled in Intune.
  - Conditional Access stays report-only, and Microsoft's security defaults are left on.
  - When Beacon itself (not CI) runs the Microsoft 365 step, it needs a client secret. Without one, that onboarding step is skipped.
- **Fieldbook keeps its accounts in memory,** so restarting it empties it and a reconcile refills it. Access reviews are driven through the API; there's no reviewer screen in the UI yet.
- The workflow engine is a small purpose-built one, not ServiceNow. It shows the same ideas: catalog items, approvals, tasks and automated fulfilment.

## Why I built it

IT support and system administrator postings in Calgary keep asking for the same things: Active Directory administration, account lifecycle, PowerShell automation, ticketing with SLAs and ITIL process. I built this so I could do each of them end to end, not just list them.

<details>
<summary>Re-recording the demo</summary>

```bash
BEACON_STEP_DELAY=0.9 beacon &
python scripts/record_demo.py --url http://localhost:8000 --out docs/media
ffmpeg -i docs/media/demo.webm -vf "setpts=PTS/1.4,fps=15,scale=1280:-2" -c:v libwebp_anim -q:v 70 -loop 0 docs/media/demo.webp
```
</details>

MIT licensed.
