# Release notes — PIM Manager

PIM Manager is privileged-access governance for Microsoft Entra ID and Azure. It keeps administrator
accounts, PIM delegations and PIM policies in line with the desired state you manage in the PIM Manager,
and lets administrators activate their access from the PIM Activator browser extension.

This file lists what changed in each release. **Versions are listed newest first.** Recent releases are
listed one by one; older history is summarised by version range. Where an upgrade needs something from
you, the entry says so in an **Upgrade note**.

Project home: https://github.com/KnudsenMorten/PIM4EntraPS

---

<!-- next release entry goes here -->
## 3.1.126 -- 2027-01-01

Type: Security update

- New: If an update is stopped halfway, the next check or the next night finishes it. The check comes every 15 minutes. There are three tries at most. If it still isn't done, the SuperAdmins are told.
- New: The update job uses less memory, and writes down how much it used. That shows why an update was stopped.
- Fix: PIM Manager makes a first sign-in pass by itself only for an account it made. For other administrators the page Accounts & TAP says what to do.
- Fix: A pass is only made when it is clear whose account it is and who gets it. If it isn't, no pass is made, the old one stays, and PIM Manager says what to do. Sometimes that takes a SuperAdmin.
- Fix: This version has the same program as 3.1.125, with a new number.

## 3.1.125 -- 2027-01-01

Type: Security update

- New: If an update is stopped halfway, the next check or the next night finishes it. The check comes every 15 minutes. There are three tries at most. If it still isn't done, the SuperAdmins are told.
- New: The update job uses less memory, and writes down how much it used. That shows why an update was stopped.
- Fix: PIM Manager makes a first sign-in pass by itself only for an account it made. For other administrators the page Accounts & TAP says what to do.
- Fix: A pass is only made when it is clear whose account it is and who gets it. If it isn't, no pass is made, the old one stays, and PIM Manager says what to do. Sometimes that takes a SuperAdmin.

## 3.1.124 -- 2026-12-31

Type: Feature update

- New: Name your emergency accounts. On the page Emergency access a SuperAdmin adds the sign-in name, writes a reason and saves. If your company uses a second person for approvals, another SuperAdmin approves it first. Until one is named, Global Administrator is taken from somebody who has it permanently only after a SuperAdmin's yes.
- New: Until an emergency account is named: only a SuperAdmin can say that a permanent Global Administrator is an ordinary administrator, and then take the role away. Another administrator is told so, and nothing is changed. Once an account is named, and approved where needed, it is protected, also in a run that has started.
- New: When you import an account that looks like an emergency account, PIM Manager says so and offers to name it as one.
- New: A new hybrid worker server gets no NAT gateway of its own, which saves that part of the Azure cost. Its way out is tested at the build and after every update. A gateway you already have stays.
- New: If a user or a role that PIM Manager didn't make is in one of the administrator roles of its database, Home names it, the update goes on and nothing is taken away.
- Fix: The setup of the hybrid worker server first reads whether Azure offers the size and the region to you. If Azure has no room, it says why, and tries the next size when you did not choose one.
- Fix: When no owner can be asked about a request for temporary access, the person who asked reads why it waits, in the portal and by mail. The owners are asked as soon as they are known. After 24 hours it ends, and that is said too. A request through the request API waits in the same way.
- Fix: After a support session the card Support access shows whether the access to the database is closed, and whether anything of Invardia's access is left in the group that administers the database: when that was read, or why not.
- Fix: Admin accounts says why an account you chose to delete is still there, and what to do.
- **Upgrade note:** Does a program of yours call Revoke or Make eligible? While no emergency account is named, PIM Manager refuses it and changes nothing when the account has Global Administrator permanently. Name your emergency accounts first, or let a SuperAdmin do it on the page.

## 3.1.123 -- 2026-12-31

Type: Feature update

- New: A program that changes administrators, departments, companies, end dates or the access list must also send what it had read before. Otherwise nothing is saved: it gets answer 409, and readField names the missing field.
- New: On Guards a SuperAdmin can choose that accounts seen for the first time, that should already be off, are switched off without a yes. Until then PIM Manager asks first.
- New: If somebody changed the same line after you opened it, you see both values and choose. Imports and most planned jobs follow this too. The fetch from a managing company can still overwrite when a shared group is renamed.
- New: All lists in one save are saved together, or none. A save that needs a second person changes nothing before the yes. What you prepared comes back in the same browser after a new sign-in, for 7 days.
- New: Raising a guard limit, or switching off the second person for a release, can also need a second SuperAdmin. Changes to emergency accounts are refused at once. Owners, sponsors and approvers are picked from the list of people.
- Fix: Importing exactly one administrator, or duplicating a group to exactly one new name, did not work. Both work now. In an earlier version, make that one by hand.
- Fix: Discovery opens with nothing ticked, and says who gets access before you prepare a suggestion.
- Fix: An owner that is already set stays. If the file or Entra has another owner, you see both and choose.
- Fix: In your own Active Directory: if the mail about accounts that wait for your yes can't be sent, the other accounts still go off, and the Jobs page says that the mail failed.
- Fix: A job that Azure stopped starts again by itself. What you type in a list stays when new data arrives. A new package is asked for at once when you change which companies a right reaches.

## 3.1.122 -- 2026-12-30

Type: Security update

- New: If your company takes back a right that a managing company shares with you, it stays away. It does not come back with the next package from the managing company.
- New: What a person had counts as gone only when Microsoft no longer shows it. Until then PIM Manager asks again, and the Jobs page says what is still open.
- New: A new administrator must change the first password at the first sign-in. While the mail with the password can't be sent, the account stays switched off. After three tries the SuperAdmins get a mail.
- New: If PIM Manager sees an account in your own Active Directory for the first time and it should be off, it asks for your yes first. The mail names the account and says why it waits and what to do.
- Fix: If a new version does not work in your installation, the earlier version comes back only when that is safe. If it can't come back, you get a mail the same night, and the next newer version is installed automatically.
- Fix: If PIM Manager can't see who can use a group because the licence is missing, it does not delete the group. An emergency account could depend on it.
- Fix: A new version of the server worker is put in place completely before the old one goes. A folder with a changed or missing file is replaced by the released one.
- Fix: The check no longer stops with an error when a line names an unknown administrator and nobody on the list has a sign-in name.
- Fix: A restore no longer ends with an error because of a right that it left out on purpose. It names that right.

## 3.1.121 -- 2026-12-29

Type: Feature update

- New: A clean-up removes only access that PIM Manager gave itself. What somebody else gave stays, and the page names it. A line that says Remove, and a person who left, still lose the access that the line names.
- New: A person who leaves now also loses direct roles and group ownership that a line names. At the first run after this update that also happens for people who left earlier. The Jobs page names them.
- New: An end date without a time counts until the end of that day in your time zone. Before access ends because of a date, the page names it at least 24 hours ahead.
- New: If a name on the list of emergency accounts is not found in Entra ID, Home says so and you get one mail. An emergency override always ends and puts back every group.
- New: An existing group with the name of a definition is used only if the highest administrators could have made it; others wait for your yes. If two administrators share a user name, Home says which name to change.
- Fix: A removal, a large save and an update are shown as done only when PIM Manager has seen the result. Until then the page says what is still open.
- Fix: An administrator can no longer change, or get a pass for, a person with more access than they have themselves. Mail settings are for a SuperAdmin.
- Fix: If two people change the same line, the second is told. Before an older copy is put back, the page names the newer lines that would go and asks for your yes.
- Fix: Alerts go to the SuperAdmins when nobody else is set, each person gets a mail once, and a mail that could not be sent is sent later.
- Fix: A start or update file that you saved before this version stops once and names the command that goes on. An installation asks Invardia for the signed version before it changes anything.

## 3.1.120 -- 2026-12-29

Type: Feature update

- New: Access packages, the guided workflows and other pages adjust to your window. In the Delegation overview and the Access map you can drag the lower panel or fold it away, and PIM Manager remembers your choice.
- New: PIM-only mode in Azure is now part of the list under Discovery & gaps. It shows the name of each subscription and says what the mode is for.
- New: The menu has one entry, Documentation, with two tabs: How PIM Manager works and, for administrators, System Documentation. Old links still work.
- New: A request that waits says why it waits, who can release it and, if you can't approve it yourself, why not.
- New: If a request in the access request portal needs no approval, the person gets a code by mail and types it in the portal before access is given. Requests that need an approval work as before.
- Fix: The top of the page shows the whole version number, for example 3.1.120, not only 3.1. A next run is no longer shown with a time in the past.
- Fix: If you select Cancel while a guided workflow is still working, nothing more is added to your changes afterwards.
- Fix: If a change waits for something that is not there, for example a group, the run counts as failed after two hours. Before, it could look fine for days.
- Fix: The engine now also checks Invardia's signature on a support change that you approved. Defender role changes that support sent before this update must be sent again.
- Fix: If nobody is SuperAdmin, setup gives access only to named people who never had access here before. It no longer gives access back to a person you removed.

## 3.1.119 -- 2026-12-28

Type: Feature update

- New: If no run has ended well for an hour, an installation connected to Invardia reports it, and Invardia sends you a mail. This is on by default. If you switched this report off, it stays off.
- New: A second person is now a setting, off by default; if you had chosen that nobody approves their own requests, it stays on. For a large removal you type the number of rows. The audit log says who approved alone.
- New: When somebody changes the emergency accounts, or the applications that may use the API, every SuperAdmin gets a mail with who, what and when. If nobody could be told, the page says so.
- New: Setup removes only the database access and firewall rule that setup itself added, not what was there before. The audit log shows when it opened and closed them.
- New: The Jobs page names a person with access who has no account in Entra. The mail about the database setup job gives the time and, if known, the name. An unfinished change turns red after 24 hours.
- Fix: Before, the report only counted people who are directly in a group marked Tier 0 or Tier 1.
- Fix: Now it also counts access through groups in groups, Tier 0 roles given outside PIM Manager, and says what it could not check. A figure can also go down; that does not mean that access was taken away.
- Fix: Your figures can therefore change with the update although nobody's access has changed; you have to do nothing, but look at new names in the list.
- Fix: In a new installation, a person who signs in and has not been given a role now sees nothing; before, that person got the standard role for everybody.
- Fix: Existing installations keep what they have, and an administrator can change it with one button under Manager access & roles; in a new installation you give each person a role first.

## 3.1.118 -- 2026-12-28

Type: Feature update

- New: The Audit page shows in red when a change was started and its end was never recorded, so you can look at that change yourself.
- New: If a person you defined has no account in Entra, the Jobs page says so. If it is still so after 60 minutes, you get one mail.
- New: If a run waits for another run that is still going, the Jobs page shows it. After 24 hours you get a mail. The run starts by itself.
- New: If the database setup job is started or changed outside an update, you get a mail with the time and the name.
- New: Setup gives the engine two Microsoft Graph rights: DeviceManagementRBAC.ReadWrite.All and RoleManagement.ReadWrite.Defender. They do nothing until you switch the feature on. You may refuse them; then only this feature is left out.
- Fix: On some installations with a private database, a setup job could give removed administrators access again and switch on features you had switched off. It now adds administrators only when there are none, and leaves your choices alone.
- Fix: The Tier report now counts like Reports > Tier impact, including access through groups in groups. Figures can change. A figure can also go down; that does not mean that access was taken away.
- Fix: In a new installation, a person who signs in without a role gets no access. An existing installation keeps its setting; you can change it under Manager access & roles. The request portal's sign-in is also stricter.
- Fix: If the SQL server is already in use, setup keeps its administrator. A new server gets the administrator group from the start. Rights PIM Manager's own identities have from an earlier version stay; you decide if they should go.
- Fix: When an administrator account is switched off, its sign-in sessions end in the same step. Sign-in methods that can't be read show "not checked", not none. If a mail could not be sent, the job says why.

## 3.1.115 -- 2026-12-25

Type: Fix-only

- Fix: In versions 3.1.107 to 3.1.114 the hybrid worker changed nothing in Active Directory. It works again when it has this version. If you use one, check your groups in Active Directory for access that should have ended.
- Fix: If the hybrid worker can't work in Active Directory while changes wait, its jobs are shown as failed and you get one mail. Before, they were not shown as failed, and no mail was sent.
- Fix: If Microsoft answers that a membership is already gone, PIM Manager checks that and finishes the offboarding. Before, it could show the offboarding as not done although no access was left.
- Fix: The page shows whether an account is on or off in Entra, and when PIM Manager read it. If PIM Manager has not read the account yet, it says "Not known".
- Fix: If a PIM policy can't be read, the Jobs page counts it as not read. Before, it could be counted as created or unchanged, although nothing was written.

## 3.1.114 -- 2026-12-25

Type: Fix-only

- Fix: If Microsoft refuses a removal in an offboarding, PIM Manager asks again for that access, and for what it could not read. Other access the person has is shown on the Jobs page, and you decide.
- Fix: If a person, group or role can't be looked up just now, the removal waits and stays on the list. It is recorded as done only when PIM Manager could read that the access is gone.
- Fix: If its settings, its licence or an answer from Microsoft can't be read, PIM Manager changes nothing on that basis. It says so and tries again at the next run.
- Fix: If a job can't start because the licence can't be read just now, the page says so. Press Run now again.
- Fix: Pending changes shows why a change is still waiting, also before the first try. Access that Microsoft can't remove yet because it was given minutes ago is removed at a later run.

## 3.1.113 -- 2026-12-25

Type: Fix-only

- Fix: The card on Create access and the buttons on Admin accounts now open a short wizard: choose the person, choose the groups, review and commit.
- Fix: When you approve a policy change, PIM Manager now starts the job that makes it. If the job cannot be started right away, the page says so.
- Fix: If Microsoft refuses to remove an access, PIM Manager asks again every run, also for earlier offboardings. While that is open, all the person's direct access in PIM's groups is removed. Afterwards, access is only shown on the Jobs page.
- Fix: The Dashboard says that drift was corrected only when the last run really changed something.

## 3.1.112 -- 2026-12-24

Type: Fix-only

- Fix: After a new installation, PIM Manager could ask people to sign in again about every hour. The installation now finishes the sign-in setup itself and checks it.
- Fix: A first installation could stop because Microsoft Entra ID did not show a new group yet. The installation now waits and looks again.
- Fix: The Reports page in Settings now also loads when a report goes to one person only.

## 3.1.111 -- 2026-12-24

Type: Fix-only

- Fix: When you commit configuration changes and queued actions together, PIM Manager now says how many queued actions were not committed. The message is red instead of green, so you know to look in the queue.
- Fix: If a part of PIM Manager does not load and your licence cannot be checked, the pages now say it is a fault and what to do. They no longer call your installation Community because of it.
- Fix: The rights of the database roles are checked more strictly.
- Fix: A repeated request to Microsoft now always carries its original content.

## 3.1.110 -- 2026-12-24

Type: Feature update

- New: If Azure stops a PIM Manager job, for example during maintenance, PIM Manager now says so in plain words and tells you what was not done. The job starts again at once or runs at its next normal time.
- Fix: An installation that took version 3.1.107 or 3.1.108 could stop updating itself, because one check before the update always failed. The check is repaired and is now tested on a real database.
- Fix: If Azure has no room in a region, the installer now says so in plain words, and running it again works. It also stops before changing anything when you name another region for an existing installation.
- Fix: Giving someone access with a setup script now sends the same alert as the Access page. When you approve that Invardia Support adds a person, the change now goes through; the page shows the date and support ticket.
- Fix: A password or access token written directly in a job's settings is now refused; PIM Manager reads it from your Key Vault. The message names the setting and how to fix it.
- Fix: More settings live in the database, and what you switched off stays off. The support page shows until when support's database access is open. The rights of the database roles are checked more strictly.

## 3.1.109 -- 2026-12-24

Type: Feature update

- New: If Azure stops a PIM Manager job, for example during maintenance, PIM Manager now says so in plain words and tells you what was not done. The job starts again at once or runs at its next normal time.
- Fix: An installation that took version 3.1.107 or 3.1.108 could stop updating itself, because one check before the update always failed. The check is repaired and is now tested on a real database.
- Fix: If Azure has no room in a region, the installer now says so in plain words, and running it again works. It also stops before changing anything when you name another region for an existing installation.
- Fix: Giving someone access with a setup script now sends the same alert as the Access page. When you approve that Invardia Support adds a person, the change now goes through; the page shows the date and support ticket.
- Fix: A password or access token written directly in a job's settings is now refused; PIM Manager reads it from your Key Vault. The message names the setting and how to fix it.
- Fix: More settings live in the database, and what you switched off stays off. The support page shows until when support's database access is open. The rights of the database roles are checked more strictly.

## 3.1.108 -- 2026-12-23

Type: Feature update

- Fix: The update that copies the list of who may use PIM Manager into its protected table no longer sends a notice about it. The result is in the update log. You still get an alert when someone changes who may use PIM Manager.

## 3.1.107 -- 2026-12-23

Type: Feature update

- New: When Azure stops one of PIM Manager's runs, for example during platform maintenance, PIM Manager now says so plainly instead of showing a general failure.
- Fix: Who may use PIM Manager now comes only from its database, and people are matched by their Entra account. The last SuperAdmin can never be removed.
- Fix: A bulk change or a sensitive edit now goes ahead only for the rows that were approved. Nobody can approve or extend their own request.
- Fix: An update that fails to start is rolled back, and a run that Azure never starts is started once more.
- Fix: Support access and the reporting of rights are tighter.
- Fix: You can decide older access reviews again.
- Fix: Make eligible keeps the standing assignment if it cannot record the change.
- Fix: The help texts of the scripts are clearer.

## 3.1.106 -- 2026-12-22

Type: Security update

- Fix: A role now goes only to the person whose Entra account is recorded for it, never to someone else signing in with the same name. Accounts are linked automatically; anyone who briefly sees fewer rights gets them back within minutes.
- Fix: An installation now goes back to an older version only when Invardia sends a signed rollback. No setting on the update job can move it back.
- Fix: The script that adds an MSP admin now reads the naming rules from your PIM Manager settings only.
- Security update: the 3.1.105 fixes for PIM Manager Pro and Community (roles only by the recorded Entra account; updates never move back on their own).

## 3.1.105 -- 2026-12-22

Type: Security update

- Fix: PIM Manager now gives a role only to the person whose Entra account is recorded for it, not to anyone who signs in with the same name. People named in Manager access are linked to their Entra account automatically. If someone sees fewer rights after the update, they get them back within a few minutes, once their account is linked.
- Fix: An installation now goes back to an older version only when Invardia sends a signed rollback. No setting on the update job can move it back.
- Fix: The script that adds an MSP admin now reads the naming rules from your PIM Manager settings only.
- Security update: roles go only to the person whose Entra account is recorded; updates never move back on their own.

## 3.1.104 -- 2026-12-20

Type: Security update

- Fix: Some checks of the nightly update ran without your tenant id. They now take it from the identity the update job signs in with, or from your Azure subscription, so each check runs in full.
- Fix: The rights PIM Manager holds at the top of your tenant showed as not read. They are now read and shown as held or missing.
- Fix: Some fix commands that PIM Manager shows contained a placeholder instead of your tenant id. They now name it.

## 3.1.103 -- 2026-12-20

Type: Feature update

- New: PIM Manager reads once a day whether Microsoft's PIM-only mode is on for each Azure subscription it manages and shows it on Discovery & gaps. Home warns you when Deny would refuse a right the engine still needs there.
- New: The Policy templates page lists Microsoft PIM's custom extensions and the role and group settings that use them. PIM Manager only reads them.
- New: On Delegation overview a SuperAdmin can make many standing role assignments eligible at once, after a preview; above your bulk limit (five unless you changed it), a second SuperAdmin must approve. Each row can be undone for 30 days.
- Fix: A failed update was reported to Invardia again at every check. It is now reported once.
- Fix: When one report about an update got no answer, the rest were not sent. Each report is now tried again, and the end of an update is sent later if it could not be sent at once.
- Fix: Every warning PIM Manager reports now carries a reason and a code, and a try that will be repeated is reported as a warning, not as a failure.
- Fix: A Reader right given at the top of your tenant was reported as missing. It is now counted.

## 3.1.102 -- 2026-12-19

Type: Feature update

- New: The Updates page shows whether the job that installs Microsoft's security updates is set up, when it last ran and how it ended. If something is wrong, the reason stands below it.
- New: If reports to Invardia are switched on, the job that installs Microsoft's security updates reports its own result. It asks your setting at every run and sends nothing when reports are off.
- Fix: To find the owners of its groups, the engine loaded every group in your tenant with all its owners. It now reads only the groups PIM Manager defines.
- Fix: An update switch stored as off now always counts. The page says who switched it off, or that this is not known.
- Fix: In a private network, PIM Manager now names the DNS record that is missing for its key vault, with zone and record.
- Fix: At an installation with more than one key vault, moving secrets into the key vault stopped. PIM Manager now uses its own vault, found by its Azure tags.
- Fix: When Invardia support saves a change, the reason it gave is now in the change log and in the mail.

## 3.1.101 -- 2026-12-19

Type: Fix-only

- Fix: In a rare case the image update job stayed on its old version after an update. It now follows every new version.
- Fix: When the image update job could not be moved, the update still said that every job was on the new version. It now names that job and tries again every 15 minutes.
- Fix: After three failed runs the image update job went back to its earlier image, also when the new image was fine. It now stays on an image that has already proven itself.
- Fix: A nightly update could make the engine smaller. With many groups and owners in the tenant, it could then run out of memory. An update no longer makes the engine smaller by itself.

## 3.1.100 -- 2026-12-18

Type: Feature update

- New: If PIM Manager finds no SuperAdmin in your directory, every page says so and tells you which setting to check and how to fix it.
- New: Installations with fewer than 15,000 users, groups and enterprise apps run the engine with 1 CPU and 2 GiB, which lowers the Azure cost. Larger installations keep the bigger size.
- New: Get Started explains how the engine starts and when a job that has not run starts again, so you can see that nothing is missed.
- Fix: When an extension is denied, the access ends on its date and PIM Manager does not give it again by itself. Only a PIM administrator can give it back, on My people.
- Fix: At an installation with more than one key vault, image updates and the refresh of your own CA certificates use PIM Manager's own key vault, found by its Azure tags, never the first in a list.
- Fix: When more than one Log Analytics workspace is in reach, PIM Manager no longer takes the first one for SQL auditing. An image update warning now starts with the error code it got.
- Fix: When PIM Manager cannot confirm a change Invardia support saved, it holds the change and tells you to save it again.
- Fix: When Invardia support asks to add a person, a SuperAdmin of your installation approves it first by default. Your administrators get a mail with the ticket number.

## 3.1.97 -- 2026-12-17

Type: Feature update

- New: PIM Manager never makes the Invardia Support app a member of the SQL admin group, also not during an installation that the app runs. The database steps of such an installation run through the installation's own database job. If an installation stops half way, run it again from the same computer and folder; it then removes anything it gave.
- New: On a new installation, the updater gets only the database rights it needs to apply each release. An existing installation keeps the rights it has.
- New: Every version you read in PIM Manager has three numbers: in the header, on the Jobs page, in the reports and on the documentation page.
- Fix: From 1 January, PIM Manager would have treated new job runs and access reviews as older than those of December. It now goes by the real date. Nothing had gone wrong yet: the fault would first have shown in January.
- Fix: If the setting that proves sign-in requests cannot be read, PIM Manager waits with its changes, tells you on Get Started and in a mail, and never treats the setting as switched off. Contact Invardia support when you see it.
- Fix: When updates from Invardia are switched off, PIM Manager installs no new feature version until you switch them on again. Security updates always install. If you switched it off before, it takes effect only when you set it again.
- Fix: A trial installation that Invardia support sets up no longer records its edition by itself. The licence request starts when you add a licence.
- Fix: The documents no longer name a time limit for security updates, and they say that the local administrators of the servers that run the hybrid worker are not managed by PIM Manager.
- Setup: A deployment that signs in with a certificate or a client secret must be allowed to read applications in Microsoft Graph (Application.Read.All). If it is not, the setup stops before it creates any resource and says so.

## 3.1.96 -- 2026-12-16

Type: Security update

- Fix: PIM Manager never takes the last Global Administrator of your tenant away by itself, whatever groups the role comes through. If it cannot check, it waits and tries again.
- Fix: Only the affected change waits. It is shown on Operations > Guards and in a mail, and a SuperAdmin can release exactly that change.

## 3.1.95 -- 2026-12-15

Type: Security update

- Fix: PIM Manager now finishes its own part of an image update in every run, and reports which Microsoft image your installation runs on.
- Fix: Setting up a new private installation no longer stops at the Key Vault step.
- Fix: PIM Manager changes the network settings only of a Key Vault it made itself. Network rules that others added stay as they are.

## 3.1.94 -- 2026-12-15

Type: Security update

- Fix: When Microsoft publishes a newer version of the image PIM Manager runs on, your installation gets it by itself, without waiting for a new PIM Manager version.
- Fix: Jobs that are already running are not interrupted. If PIM Manager does not work on the new image, the previous one is put back.

## 3.1.93 -- 2026-12-15

Type: Fix-only

- Fix: An update counts as finished only when every PIM Manager job and app runs on the new version. If one does not, the update is reported as failed and names it.
- Fix: When a support session ends, PIM Manager keeps checking until it has confirmed that the administrator access to the database given for that session is removed.
- Fix: PIM Manager no longer manages the local administrators of servers that run its hybrid worker.
- Fix: When you switch off a source, its earlier findings in drift and coverage stay listed as not known. They are not shown as fixed just because the source is off.
- Fix: The daily workload check has a time limit, so it no longer runs for hours. Alert mails reach every recipient when the addresses are separated by a vertical bar. Job and server problems have clearer messages.

## 3.1.92 -- 2026-12-13

Type: Fix-only

- Fix: A change made by Invardia support is carried out only when it comes with a signed request that PIM Manager checks first.
- Fix: On a private installation, support can read diagnostic information through a separate read-only identity with only the rights it needs. Every read is recorded in your installation.
- Fix: A job run that makes no progress for a long time is stopped, so it never blocks the next run or an update. A new setup check shows that every job has its designed time limit.
- Fix: PIM Manager returns to an earlier version only when Invardia's signed release for your installation marks the rollback.
- Fix: When signed requests are enforced, each change needs a fresh sign-in, which your session renews itself; a script reusing one is refused. Reading is unaffected. Read consent gives support read-only access. Job history shows the newest finished run per version.

## 3.1.91 -- 2026-12-12

Type: Fix-only

- Fix: A security update lets a running job finish on its current version. The next run uses the update.
- Fix: Every part of PIM Manager, including the hybrid worker, takes its update channel and version from Invardia's signed release for your installation.
- Fix: PIM Manager's services sign in with certificates or managed identities, never with stored client secrets.
- Fix: The edition always follows your signed licence. When you install for managed tenants, the database step asks you to sign in once more with Microsoft's standard sign-in.

## 3.1.90 -- 2026-12-12

Type: Fix-only

- Fix: On the hybrid worker server, only Windows and PIM Manager's own accounts can use the server's identity. Run each product on its own hybrid worker server.
- Fix: New installations name the image pull identity id-pim-pull and the SQL setup identity id-pim-sqlsetup. Existing installations keep their current names and keep working.

## 3.1.89 -- 2026-12-12

Type: Fix-only

- Fix: PIM Manager now asks for the write rights for Intune and Defender roles only while that feature is switched on. A new installation does not get them. An installation that already has them keeps them for now; PIM Manager shows them as not needed while the feature is off.
- Fix: PIM Manager now writes a secret only to your installation's own key vault and only under the names it uses itself. A relay password stored under another name is moved once to the standard name; the old secret is switched off, never deleted.
- Fix: The as-built document is no longer sent to Invardia. You download it in PIM Manager, or it is saved in your own storage.
- Fix: An alert mail now ends with "See details and history" and a link to your environment's page in the Invardia portal. When that page is not known yet, the line is left out.
- Fix: Security updates are installed even while feature updates are held. Before old data snapshots are removed, the decision is written to your audit log first. Special characters (such as æ, ø, å) now arrive correctly in every request PIM Manager sends.

## 3.1.88 -- 2026-12-11

Type: Feature update

- New: The bar at the top of a page now also names automatic offboarding, reminders, group deletion and, on a Community installation, the connection to Invardia, with a link to each setting.
- New: On a private installation, Get Started shows the addresses that must pass your firewall without TLS inspection, and whether the last update check found a problem there. The same list is in the documentation inside PIM Manager.
- Fix: The image no longer contains Microsoft's .NET developer tools, which carried a High security finding in a Microsoft component. PIM Manager never used them.
- Fix: Invardia support can change your installation through its support connection only with a request signed by Invardia. Until then, such a change is refused and recorded in your audit log.
- Fix: When the check of the shared mailbox's send right has failed, PIM Manager holds the mail instead of sending it, and Get Started shows the fix.
- Fix: Update checks wait when Invardia is busy. After an engine update, strict mode now only warns; it no longer lowers a limit. Support access is taken back from every assignment it made. Special characters now arrive correctly in mail.

## 3.1.87 -- 2026-12-09

Type: Feature update

- New: If your firewall inspects encrypted traffic, Invardia support can add its CA certificate to your installation, kept in your own key vault. PIM Manager trusts it. See it under Support > About; admins get a mail before it expires.

## 3.1.86 -- 2026-12-08

Type: Security update

- Fix: Your installation now runs Microsoft's newest .NET security update (.NET 10.0.16). Nothing else changes.

## 3.1.85 -- 2026-12-08

Type: Fix-only

- Fix: Internal tests and checks were tightened. Nothing changes in how PIM Manager works for you.

## 3.1.84 -- 2026-12-08

Type: Feature update

- New: Settings has a new card where you choose whether the PIM Manager web app runs all the time or starts when someone opens it. On demand is the default and costs less: the first page after a quiet period takes a little longer to open. Your choice is kept on every update.
- New: When Microsoft publishes a security fix for the image PIM Manager runs on, your installation receives it on the version it already runs. You no longer need to move to a newer version to get the fix.
- New: When a page depends on a setting that is switched off, a bar at the top says so and links to that setting.
- New: For a private installation, the setup prints the addresses that must pass your firewall without TLS inspection. When a secure connection breaks inside your network, the message names TLS inspection as the likely cause.
- Fix: Time-limited support access is closed by the updater within about 15 minutes of its end, also while the web app is not running.
- Fix: An installation that already holds its current licence no longer asks for a new one. An installation waiting for its licence, or holding one it cannot read, now says so.
- Fix: The Licence page now explains the upgrade from Community to Pro through the installer, which keeps your data and your update ring. The separate upgrade script is retired.
- Fix: After an update, the installation reports its full status again instead of a partial one. Image builds wait while Azure recreates the build pool. Older snapshots of active assignments are cleaned up while the newest trusted ones are kept.

## 3.1.83 -- 2026-12-07

Type: Feature update

- New: Alerts about failing jobs are calmer. An alert comes from the 3rd failed run in a row; critical jobs and jobs that run daily or less alert at the first failure.
- New: The coverage mail starts by saying whether anything is broken, then explains each finding.
- Fix: The hybrid worker and the installer use the installation's own update ring.
- Fix: Admin accounts that waited for a mail sender or for new temporary access pass options are planned on the engine's next run, instead of hours later.
- Fix: Access reviews find every owner of a department when the owners are separated by a vertical bar, a comma or a semicolon.
- Fix: The base image is Microsoft's current sdk:10.0-noble 10.0.404.
- Fix: Database auditing is set up without an empty filter, which Azure refused, and a busy update check waits and tries again.
- Fix: A Pro installation no longer reports Community after an update.

## 3.1.82 -- 2026-12-05

Type: Feature update

- New: The SQL database audit records every statement of every identity and keeps it 90 days. The updater brings existing installations to it.
- Fix: Updates follow the ring Invardia keeps for each installation (the ring is no longer sent with the check). When the answer is unclear, nothing is updated.
- Fix: Update and licence calls wait and retry when Invardia answers busy.
- Fix: New installations use a 12-character name code. Existing installations keep theirs, and a taken name stops the install before anything is created.
- Fix: Support access changes only on a clear answer from Invardia, and closing it takes back its schedules.
- Fix: PIM Manager follows every action it starts to its result. Settings show what is stored, with Reset to the default, and an unreadable store is said, never shown as defaults.
- Fix: Membership reads on role-assignable groups are made from the member's side.
- Fix: A group membership added outside PIM is reported as its own state instead of a convergence alarm.

## 3.1.81 -- 2026-12-04

Type: Feature update

- New: Support access can be set to Read only in the Invardia customer portal, which never gives admin rights.
- New: Enabling a feature also switches on the features it needs.
- Fix: Intune and Defender XDR role catalogs are read whenever the Intune + Defender XDR connector is on (no longer only with Discovery sweep), and Check again on Discovery and gaps reads them first.
- Fix: Groups adopted from the Desired vs Live page get their type from their name (permission-group names become permission groups).
- Fix: A new Pro installation asks for its licence on the engine's next run.
- Fix: The updater uses its own database user, and the Invardia Support app gets database admin access only while a support session is open.
- Fix: The v1 data importer can write its rows again.
- Fix: The Get Started menu entry shows how many required steps are still open, and each step has its own address (Back returns to the previous step).
- Fix: A licence issued for another product is refused with a message that names that product.

## Microsoft's .NET SDK image (2 Dec) -- 2026-12-02

Type: Security update

- Fix: Your installation now runs on a Microsoft security update of the base image. Nothing else changes.

## 3.1.80 -- 2026-11-30

Type: Feature update

- New: The hybrid worker server can get a name and an Active Directory OU you choose. Someone with AD rights joins it to the domain by hand in two steps, with their own sign-in. No tool holds an AD sign-in.

## 3.1.79 -- 2026-11-30

Type: Fix-only

- Fix: The installer accepts a smaller network block for the app (a /27 or larger, instead of a /23), so a private installation fits in a /24 network your team provides.

## 3.1.77 -- 2026-11-30

Type: Fix-only

- Fix: When Invardia support asks your installation to update at once, the status shows the update as started only after the running jobs have stopped.

## 3.1.76 -- 2026-11-30

Type: Fix-only

- Fix: Invardia support can ask your installation to update at once. It stops running jobs, installs the version your update ring approves and runs a full check. If Pro updates or scheduled jobs are off, nothing updates and Invardia is told.
- Fix: The hybrid worker records the Active Directory accounts it creates or updates in the audit log, also where its database access is limited to what it needs.

## 3.1.75 -- 2026-11-30

Type: Fix-only

- Fix: The hybrid worker installs on a new Windows server: PowerShell 7 is found from Windows PowerShell 5.1, and the worker's managed service account and the one-time domain join are set up securely.
- Fix: An approved licence is picked up on time, and the hybrid worker gets its install key right after it instead of up to 6 hours later.
- Fix: Turning on the sign-in waits until PIM Manager really runs, and restarts it once if it got stuck. The setup checks also give a PIM Manager that starts on demand time to wake up.

## 3.1.74 -- 2026-11-29

Type: Fix-only

- Fix: An update no longer waits for a PIM Manager job run that hung or never started: the update stops that one run, tells Invardia support, and goes on.
- Fix: Request and approval mails are clearer: they say "temporary membership" and "sponsor department", leave out an empty company line, and point to the Microsoft Entra admin center to activate a role.
- Fix: Settings > Support access now reads "Wait for approval by your admins (default)" and "Apply automatically".

## 3.1.73 -- 2026-11-27

Type: Feature update

- New: The 15-minute security image check starts at the installation's first nightly update on this version, and after each update only the images still in use are kept.

## 3.1.72 -- 2026-11-27

Type: Feature update

- New: PIM Manager checks every 15 minutes for a security image update released to its update ring and applies it at once, separately from normal updates. Old images are removed after each update.

## 3.1.71 -- 2026-11-26

Type: Fix-only

- Fix: After a rollback, PIM Manager keeps serving the version you rolled back to until the next update, instead of switching back on its own.
- Fix: A new SMTP sender is used only after a test sent over SMTP passes. If the test fails, the reason is shown.

## 3.1.70 -- 2026-11-26

Type: Feature update

- New: PIM Manager reports its run history and when it last published data.
- Fix: After an update, only the newest version answers.
- Fix: A new SMTP sender is used only after its test mail passes.
- Fix: The Request for Access sender is checked again every hour.

## 3.1.69 -- 2026-11-26

Type: Feature update

- New: One mail sender for every part of PIM Manager, the access request portal included, with a daily check that sending works.
- New: Operations > Security image release overview lists PIM Manager's security image releases: when each was detected, when work started and when it reached each ring.
- New: The Environment report is now called System Documentation.
- Fix: Admins in role-assignable groups can be disabled and enabled again.
- Fix: In the commit view, a change no longer shows the error of a later change to the same row.

## 3.1.68 -- 2026-11-25

Type: Feature update

- New: Every access request e-mail shows your company name, the admin account to sign in with, the facts, the next steps and one button to the right page.
- New: Discovery and gaps shows Microsoft system roles that cannot be given to a group as Not delegable, not as a gap.
- Fix: The approval e-mail links straight to the request in PIM Manager, and the PIN e-mail links to the access request portal.

## 3.1.67 -- 2026-11-25

Type: Feature update

- New: With the access request portal on, a disabled admin can ask to be enabled without any setting, and an owner of the admin's department approves. Off or Auto can still be chosen.
- New: The access request mode, the address the PIN is sent to and the hours an admin may ask for are set in PIM Manager. A department with no owner is flagged.
- Fix: Add to pending changes stages a new admin at once. PIM Manager checks the name when the change is applied, and never creates over or changes an existing account it did not create.

## 3.1.66 -- 2026-11-25

Type: Fix-only

- Fix: When PIM Manager looks up a name it has not seen yet, for example in New admin account, the engine answers at once, even while long jobs run. Before, the lookup could wait behind them.

## 3.1.65 -- 2026-11-25

Type: Fix-only

- Fix: On a single-tenant installation, Settings > Features & edition shows MSP managed-tenant updates as off and locked, with the status "Not used on a single tenant". Managing and managed tenants are unchanged.
- Fix: New admin account, an existing account and the other one-off directory checks wait up to about two minutes for the directory lookup, instead of stopping after 30 seconds.

## 3.1.64 -- 2026-11-24

Type: Security update

- Fix: Fixes by Invardia support wait on the Approvals page until an Admin or SuperAdmin of your environment approves each one. An environment that never chose a mode moves to this default; an environment where a SuperAdmin chose "Apply automatically" keeps that choice.
- Fix: PIM Manager and the hybrid worker take updates only as signed releases from Invardia. The older unsigned storage-container update source is removed, and the hybrid worker no longer needs a storage right.

**Upgrade note:** an installation or hybrid worker still set to the old storage-container update source does not update and says what to set. Set the update source to Invardia (Pro) or InvardiaCommunity (Community). The hybrid worker's deploy no longer takes a source container.

## 3.1.63 -- 2026-11-24

Type: Fix-only

- Fix: When Invardia releases a security update of the Microsoft platform PIM Manager runs on, your installation applies it within 15 minutes instead of waiting for the nightly update. Running jobs are never stopped; a code release still waits for the nightly update.

## 3.1.62 -- 2026-11-23

Type: Fix-only

- Fix: The System Documentation lists PIM Manager's own identities and the Invardia Support app, with each right they hold and why. Other accounts in your tenant are not listed; the permission health check still watches every right.
- Fix: PIM Manager is built on the newest Microsoft .NET 10 base image.

## 3.1.61 -- 2026-11-23

Type: Fix-only

- Fix: Each SuperAdmin named in the PIM Manager app settings is matched once to that person's Microsoft Entra account, and only that account gets SuperAdmin rights. A name that matches no single account gets no rights.
- Fix: An installation whose SuperAdmins come only from the app settings no longer shows the first admin as still waiting.
- Fix: Handing a secret over to PIM Manager also works when Invardia support has prepared the key for it in advance.

## 3.1.60 -- 2026-11-20

Type: Fix-only

- Fix: When a PIM Manager job run has gone on far longer than usual and written nothing since it started, the update stops that one run, tells Invardia support and goes ahead. A run that is still working is never stopped.
- Fix: The update log no longer says an installation is already on a new version while it still runs the previous one.

## 3.1.59 -- 2026-11-20

Type: Fix-only

- Fix: The Who needs what table on Engine permissions shows the mail send right only on the engine identity, the one that sends mail.
- Fix: An advanced install option has a plainer name. Commands you already use keep working unchanged.

## 3.1.58 -- 2026-11-20

Type: Security update

- Fix: When Invardia support runs the install, the administrator you named becomes the first SuperAdmin, bound to their own account. If nobody was named, nobody is made SuperAdmin, and the install says so.

## 3.1.57 -- 2026-11-20

- The first SuperAdmin of a private-SQL first install is handed over once through the install Key Vault, bound to the installing person object id (nothing on the job definition); a seeded entry matches on the object id only; the heartbeat reports FirstAdminSeed

## 3.1.56 -- 2026-11-20

- A SuperAdmin sets the SMTP relay password in PIM Manager (sealed hand-over, the updater writes Key Vault); an existing install runs schema and code without the signed-in person as database admin; every database-job start has an empty body. Known limit of 3.1.55, fixed here: the attended installer re-run started the database job with settings in the start body

## 3.1.55 -- 2026-11-20

- Delegated administration ceilings open in Community; an existing install runs its database steps through the database job; the Free/Pro page mirrors the feature list

## 3.1.54 -- 2026-11-20

- Settings pages store only what a person set; stable codes for every run-report class; one naming table in the security pack; the SMTP password script never grants the writer; Database.pinned in the heartbeat

## 3.1.53 -- 2026-11-20

- Signed-request check judges derived changes by their signed rows; per-subscription Azure read; new SuperAdmins assigned to the sign-in app; docs-version in the heartbeat; docs brought up to date

## 3.1.52 -- 2026-11-19

- Security: only the engine is set up to send mail -- the mail setup steps and the commands PIM Manager shows give the send right and the mail relay password to the engine only, never to the web app (which sends no mail)

## 3.1.51 -- 2026-11-19

- Security clean-up: PIM Manager signs people in through Microsoft's built-in sign-in only -- the sign-in code of the retired shared sign-in front is removed, and a setting left over from it now refuses every sign-in; nothing changes in how you sign in or work

## 3.1.50 -- 2026-11-19

- Security clean-up: PIM Manager no longer carries the retired shared sign-in front -- updates no longer build its image, remove its stored images from the install's own registry, and no longer re-create its database schema; nothing changes in how you sign in or work

## 3.1.49 -- 2026-11-17

- Security: while the removal of the Support app's old standing database right is pending and no support session is open, the 15-minute update check runs the full update path to do it (at most once an hour); a full run no longer waits a day after it found a session open. A missing proof still waits a day.

## 3.1.48 -- 2026-11-17

- The update progress event of a failed image build carries the same retry statement as the run report (temporary, will retry, attempt), so support holds its update-failed alert while a short registry or network problem is retried.

## 3.1.47 -- 2026-11-17

- An update whose image build fails on a short registry or network problem (an image pull timeout, a dropped connection, throttling, a registry server error) tries again once at once and on the next two 15-minute runs, and tells support it will retry; only a third failure is reported as a failed update. Other build failures are reported as before.

## 3.1.46 -- 2026-11-17

- Mail can be switched off on purpose (Settings > Mail: "Not set up (on purpose)"). The mail check then shows a neutral line instead of "not working", Get Started counts the step as done, and no support ticket is raised. Mail that is switched on and fails is reported as before.

## 3.1.45 -- 2026-11-17

- Security (SECAUDIT-1a 4a, option B): the database job removes the Support app's legacy standing db_owner, then proves one JIT add + take-back through the signed procedures (PreExisting = 0), and restores exactly that membership if any proof step fails; never while a session is open; consent must be setup for the signed grant (else reported, nothing removed); read back, audited, reported to Invardia.

## 3.1.44 -- 2026-11-17

- Security (SECAUDIT-1a 4a): the database job removes the Support app's LEGACY standing db_owner (no open session marker) only after both proofs at that install -- its read-only user in pim_support_read, and one real JIT open/close recorded by the job -- in one transaction that re-checks every rule; read back, audited, reported to Invardia; never while a session is open, never another principal or role.

## 3.1.43 -- 2026-11-17

- An admin whose Entra account is gone (Deleted or Removed, confirmed read-only by object id, user name and deleted items) finishes by itself: the row is removed with an audit entry and Going live counts it done; DELETE on it answers 200 already gone. A run whose only failures are row-level catalogued data findings is a warning naming the rows and the admin action; "auto-fix available" only when that fix can run.

## 3.1.42 -- 2026-11-17

- Security: the web-identity trim's reported-only findings (WEB-IDENTITY-EXCESS, SQL-SUPPORT-OWNER, leftover database users) are internal -- a fix request to Invardia and an info line, no admin mail, no warning run; the web identity's approved Graph set is empty; the updater's retired SQL admin group JIT is removed and never re-granted; the bundle store network-rules role is on the rights list; a name ending Id/Url/Uri/Name is no secret.

## 3.1.41 -- 2026-11-17

- A schema step the quiesce held on the SAME version (the new updater's own follow-up run) is now retried every 15 minutes until it runs, instead of "nothing to do"; the ring approval stays the authority. Found at ring 0 on 3.1.40: pim.DirectoryPrincipal was missing and the people picker failed.

## 3.1.40 -- 2026-11-16

- Security (GRAPH-PICKER): the Manager (internet-facing web identity) no longer calls Microsoft Graph -- people and group lookups read pim.DirectoryPrincipal, filled by the engine (scoped: principals in PIM's groups and roles, PIM's groups, addresses named in PIM's rows); a name not found is looked up by the engine on request (validated, rate-limited, woken through pim-wake); job types run from the page are queued to the engine; a gate test refuses any Graph call from the web path.

## 3.1.39 -- 2026-11-16

- Security: on every update the updater compares the web identity (id-pim-web) with its approved rights after the roll and removes excess only where it already holds the right to (on a standard install every item is reported: run warning, one admin mail, one fix request); the Support app's db_owner outside an open session and contained users of identities that no longer exist are reported; support-change mail severity, and a failed mark-executed after an approved app proposal is recorded.

## 3.1.38 -- 2026-11-16

- Access page: impact before a give (permissions reached, Tier-0 count; a Tier-0 or large give asks first), who has a group or permission (path, remove first hop, CSV), a people x groups matrix with tick boxes, Make like (copy one admin's direct access), and Compare two admins -- all through the existing staging and guards.

## 3.1.37 -- 2026-11-16

- Access page at enterprise scale: per-column chips (type, tier, staged), Azure items grouped by management group / subscription / resource group (collapsed on long columns), faster filtering, pins, multi-select give/remove through the existing staging, and a staged-links tray with undo.

## 3.1.36 -- 2026-11-16

- Admin accounts page: one search box, office users hidden by default, filters by type / company / department / tasks, a bulk bar (disable, enable, reset TAP, revoke sessions, give access, export) through the existing staging and guards, and a compact Actions menu per row; the active-assignments warning mail says in plain words what was not read, why, and what is kept.

## 3.1.35 -- 2026-11-16

- Access page: a text filter in each column narrows only that column, so drag-drop still works on a long list (it also finds access packages and their groups); the Access packages list has a filter; the Workload recon button is removed (each workload role keeps its own status badge).

## 3.1.34 -- 2026-11-16

- An admin account whose name does not follow the naming pattern no longer blocks Save (the PIM-NAME-002 check is removed); the engine still never changes an account PIM did not create.

## 3.1.33 -- 2026-11-16

- The MCP server (/mcp) is closed by default on every installation and answers 404 until the installation is deliberately opened; an update no longer reports its own short-lived consent job as still on the previous build.

## 3.1.32 -- 2026-11-16

- The REST application API (/api/app/*) is closed by default on every installation and answers 404 until the installation is deliberately opened; the Manager pages, sign-in and the person-only assistant are unchanged.

## 3.1.31 -- 2026-11-16

- Approved applications can manage settings and commit changes through the same checks as a person (weakening held for a SuperAdmin; security controls person-only), propose admin and role changes for a person to approve, and Invardia support can apply the catalogued fix for a known failure on a ticket; application tokens must be app tokens of this tenant; Invoke-PimManagerApi.ps1 applies a one-time set of settings and permission packs.

## 3.1.30 -- 2026-11-16

- Each engine run judges the Defender XDR prerequisites from the live Defender roles it already read, so assignments a new version allows are made on the first run, and the prerequisite check runs once right after an update.

## 3.1.29 -- 2026-11-16

- An open Manager page renews its sign-in before it ends and stops calling when renewal is not possible, a refused call is logged with the signed-in user, address and browser type (rate-limited, never the token), and a row whose role was deleted in the workload after PIM Manager had assigned it is a warning instead of a failure on every run.

## 3.1.28 -- 2026-11-16

- Defender XDR runs on Unified RBAC alone with Microsoft Sentinel optional (only Data Operations roles wait for it), Unified RBAC and Sentinel are recognised from the live Defender roles so nothing has to be confirmed by hand, a Defender assignment answered with Microsoft's redirect is read back instead of failing, and a commit that changed something refreshes the tenant cache and the coverage report.

## 3.1.27 -- 2026-11-16

- Each update applies the sign-in standard itself (offline_access sessions that renew, the retired sign-in front cleaned up) and AI chat settings; the report to support has its own slot and goes out right after an update; discovery gives two same-named roles their own keys; Defender XDR assignments carry the data-source scope Defender requires; the start-up token check also refuses an expired token; a refused change is judged once; the request API app is pinned by id.

## 3.1.26 -- 2026-11-15

- Security release: every sign-in token is checked with Microsoft's own token library (Microsoft.IdentityModel 8.23.0), which PIM Manager tests at every start before it serves a request; the access request API accepts only Microsoft Entra application tokens with an app role, and API keys are removed (allow-listed applications get the role automatically); the page renews your sign-in before it ends, with Sign in again or Sign in with another account when needed; Commit and Run now wake the engine within about a minute, while the web app still holds no right on the engine's job; the web app holds no Key Vault role, and the break-glass passphrase is checked against a protected verifier in the PIM database; discovery mails are marked as information, not as warnings; Pro: chat in the Manager, answered by your own Azure OpenAI deployment without any key, under your own role (changes are only prepared, off by default).

## 3.1.25 -- 2026-11-14

- Security: the PIM Manager web app holds only its own data; it no longer holds any right to start or change the engine job. Commit and Run now are picked up at the engine's next scheduled start (within about five minutes). Each update reports any such right it finds as a security finding.

## 3.1.24 -- 2026-11-14

- Security image updates install faster: an image-only release (<release>.N, the same code and schema) swaps the images at once without the schema step or a wait for running jobs; each install reports the images it runs (digest + .NET) in its heartbeat; after an image-only swap has run successfully the old image is removed; the sign-in front 2.1.2 (ASP.NET Core sign-in packages on 10.0.15).

## 3.1.23 -- 2026-11-13

- A new What's new page (Settings > What's new) shows every release in plain words, newest first; the same list is on invardia.com and in the Community repository; the release notes describe each change by its effect

## 3.1.22 -- 2026-11-13

- PIM Manager never creates, changes or deletes a Defender XDR role any more; a group is added only to an existing role that grants no more than its definition, and any difference is reported; a permission covered by a wildcard counts as present, so the shorter way Microsoft now shows role permissions no longer fails the workload job; differences in Data sources are reported and never fail the run.

## 3.1.21 -- not released

- This version number was not released, because its changes shipped as 3.1.22.

## 3.1.20 -- 2026-11-13

- Every request to Microsoft is sent as UTF-8 with charset=utf-8, checked on the wire by a test; this does not fix the Microsoft-side mail refusal seen since 2026-11-12, which is with Microsoft.

## 3.1.19 -- 2026-11-12

- Image clean-up reports true numbers: after the deletes it reads the registry back correctly, so the kept images are counted as kept and never named missing (internal only).

## 3.1.18 -- 2026-11-12

- Image clean-up follows the Invardia contract: it reads what is in use before the roll, keeps every image in use plus its signatures and scan attestations, records its decision before the first delete, never deletes when a read fails, and reports per-repository totals in the heartbeat (internal only).

## 3.1.17 -- 2026-11-12

- The delegation overview reads eligible Azure roles in parallel across subscriptions (a tenant with 2,000 subscriptions: about 3 minutes instead of 40), and anything not read the first time is read again one by one; the Policy settings page logs how long each part of loading and saving takes.

## 3.1.16 -- 2026-11-12

- Saving policy choices plans the change at once and shows the whole flow on the same page (planning, waiting for your approval with Approve all, approved, applied); Approvals always shows its policy part; the Overview gap tile uses the coverage check and waiting policy choices are an info line; the save message no longer sounds like the second-approver setting; the updater no longer logs an error for an existing as-built database user.

## 3.1.15 -- 2026-11-12

- The registry clean-up keeps only the current and previous image plus images a running app or job really uses (untagged build leftovers go), says why any extra image is kept, and reports the counts read back.

## 3.1.14 -- 2026-11-12

- After a successful, read-back update the updater keeps only the current and the previous image in the install's own registry (plus every image in use) and deletes the rest, so only current, patched images stay in the registry. Two timing-dependent tests now check a fixed condition.

## 3.1.13 -- 2026-11-12

- Access packages in PIM Manager: Create > Access package, list / detail / pause / resume, and packages in the access map; every package gets NEW groups of its own (name ending -AP), locked to it, and pauses on any doubt -- existing groups are never touched. An install with no definitions yet no longer mails orphan-group warnings (its groups read: not imported yet).

## 3.1.12 -- 2026-11-12

- Existing office accounts (AD-synced or cloud-only) are fully supported by the importer, adopt and the Create-admin wizard and are never touched by the hybrid worker; PIM never changes an existing account it did not create. Database statistics share rounds to a whole number.

## 3.1.11 -- 2026-11-12

- Every PIM mail names its environment in the subject and first line, and the tenant in the body (MAIL-ENV). The heartbeat reports the database: tier, size, load in the last hour and statistics health (SQL-STATS-PROOF).

## 3.1.10 -- 2026-11-11

- Community installs connect to Invardia only on their user's yes (Connect this install to Invardia: health reports + updates on request); a yes claims an install key and Update now works as for Pro; no or no answer sends nothing that identifies the install. Release tools accept 4-part image-patch versions.

## 3.1.9 -- 2026-11-11

- Review all delegations now also lists Entra role holders that were assigned outside PIM -- for example partner (GDAP) groups, Microsoft apps and roles scoped to an administrative unit

## 3.1.8 -- 2026-11-11

- Review all delegations now shows exactly what grants access outside PIM Manager -- people, apps and deleted accounts with an Entra or Azure role (active and eligible), groups that hold a role and their members, and apps with high-privilege API permissions -- and no longer lists ordinary groups or their members; the Discovery and gaps report speaks only about PIM groups and PIM admins; the delegation overview reads far less (the Azure part once a night) and the page shows when each part was read; office accounts skip the steps that do not apply when you create them; updates accept the four-part version numbers of automatic image patches

## 3.1.7 -- 2026-11-11

- New admin type Existing account (office user): a person can hold PIM delegations on their own existing account; PIM finds it by its exact name, manages only its delegations and never creates, changes, disables or deletes the account, and warns when it gets more than level 4-5

## 3.1.6 -- 2026-11-11

- Security update: PIM Manager and its sign-in front now run on .NET 10.0.15, with Microsoft's latest runtime security fixes; no change in behaviour

## 3.1.5 -- 2026-11-11

- The mail sender setup now builds its send scope from the mailbox's real primary address, reuses a scope that already covers that mailbox, and only reports ready once Exchange itself confirms each sending identity is in scope (a right Exchange has not applied yet ends as pending: re-run later). Converting to private from a Linux shell (such as Azure Cloud Shell) refuses the Rebuild route up front instead of failing halfway. Releases now carry the proof that the exact released build passed its tests.

## 3.1.4 -- 2026-11-11

- An update held at night because a PIM job was still running is now tried again by the next 15-minute updater runs until it succeeds, instead of waiting a full day for the next night; it still never changes anything while a job runs.
- Release note: this version reached the first two test rings before its full test run had passed on the exact released build; that run was completed afterwards, before it was offered to customers.

## 3.1.3 -- 2026-11-11

- Secrets move into the installation's own Key Vault: the updater moves each secret into the vault and switches the app or job to a Key Vault reference, one at a time with a read-back and an automatic restore, once support has given it access to its own vault (the Setup steps say so). A rotated secret is written to the vault. FIX: moving a PIM identity to its own id-pim-<role> identity now carries that role's Key Vault access to the new identity -- before, a moved web identity lost its read access to the emergency override passphrase, so break-glass activation was refused until the passphrase script was run again.

## 3.1.2 -- 2026-11-11

- A run is reported as taking far longer than usual only when it takes more than twice as long as the longest recent good run of the same job, and at least 30 minutes -- quick runs that had nothing to do no longer lower the bar and cause false reports.

## 3.1.1 -- 2026-11-11

- PIM Manager now tells Invardia support when its updater last ran and how that run ended, and reports whether the installation's Key Vault has purge protection on and whether every secret is kept in Key Vault -- read only, nothing is changed.

## 3.1.0 -- 2026-11-10

- PIM Manager 3.1 brings together the large updates of the 3.0 series: it runs on .NET 10 LTS and PowerShell 7.6 LTS on Microsoft's current image (supported to November 2028); the Invardia support link sends its health and run results to Invardia support, retries a report that could not be delivered without mailing you, and turns amber only after three failed rounds in a row; every error code has its own page in the error catalogue on invardia.com; the approved rights list for every identity matches the code and is published with each release. Since 3.0.0 also: Get Started steps for Azure resources and Workloads and a Who needs what table; Recognised admin names with * at the start or end; drift lists only PIM-named objects; stalled or unusually long runs are shown on the Jobs page (new: Running far longer than usual) and reported to Invardia support, never stopped; Microsoft Entra access packages; install in two lines; four-eyes approval and the evidence export in both editions. No breaking change and nothing for you to do.

## 3.0.85 -- 2026-11-10

- Everywhere you see it, the link that sends PIM Manager's health and run results to Invardia support is now called Invardia support link: the on/off setting (turning it off stops all reports to Invardia support), the end-of-install check, the environment drawing and the security pack.

## 3.0.84 -- 2026-11-10

- The job that sends PIM Manager's health and run results to Invardia support is now shown as Invardia support link; a report that could not be delivered is retried and never mailed to you, and the job turns amber only after three failed rounds in a row. The approved rights list now matches the code: the updater keeps reading the SuperAdmins' mail addresses for the alert recipients.

## 3.0.83 -- 2026-11-10

- A run that stops making progress, or takes far longer than usual, is now reported to Invardia support as well as on the Jobs page: support gets one ticket per stall, closed by itself after the next good run. Nothing is ever stopped or restarted because of it.

## 3.0.82 -- 2026-11-10

- Get Started has two new optional steps: Azure resources (the scopes PIM manages and, per scope, the command that gives the engine identity User Access Administrator) and Workloads (Defender XDR, Intune, Power BI: what is missing, Confirm or Not used). Engine permissions opens with a Who needs what table: each identity by name and object id with its rights. Settings: a category click goes to the top; the leftover card is now Remove access when its definition is deleted; the Emergency override card says what it does in two sentences, gives the setup command when no passphrase is set and keeps its inputs off until then.

## 3.0.81 -- 2026-11-10

- The mail check now reads both sending identities at every installation, so the line about tenant-wide Graph Mail.Send is checked instead of shown as not checked; when it cannot be read it no longer keeps the Mail sender step open. User Access Administrator is no longer mentioned when no Azure resource delegation is defined.

## 3.0.80 -- 2026-11-10

- Admin accounts whose name ends with the admin marker (for example jdoe-a-id) are now found: 'Recognised admin names' accepts * at the start or end (Admin-* = starts with, *-a-id = ends with). The drift page and mail list only PIM-named objects in an area with no definitions, a failed definitions read shows as not checked, and administrative units carry their own label. The commit watcher says queued and on hold instead of saved and waiting.

## 3.0.79 -- 2026-11-10

- The Engine permissions check on the Get Started and Home pages now always checks the engine identity. At some installations it checked the PIM Manager web app instead and listed rights as missing that the engine already holds.

## 3.0.78 -- 2026-11-10

- PIM Manager now runs on .NET 10 LTS and PowerShell 7.6 LTS (supported to November 2028): the PIM Manager image is built on the current .NET 10 base and patched at every build, and the sign-in front (2.1.0) runs on a minimal, current .NET 10 runtime image. .NET 8 and PowerShell 7.4 reached end of support on 10 November 2026. Also: the permission check on the Home page no longer fails with an error at some installations. (3.0.77 was not published.)

## 3.0.77 -- 2026-11-10

- Not published: this version was stopped before it was released; everything in it ships in 3.0.78.

## 3.0.76 -- 2026-11-10

- PIM Manager now ships its approved list of rights for every identity it creates, generated from the rights the code grants, so Invardia can check the live rights every day. New installations grant the engine only the Microsoft Graph permissions it needs. The documentation now describes the two-line install, the Community nightly updater, the free second approver and evidence export, and the time-limited support database access exactly as the code does.

## 3.0.75 -- 2026-11-10

- Microsoft Entra access packages: PIM Manager can let an access package decide who gets onto a delegation group, while PIM keeps deciding how that access is activated. It acts only when a package is defined; switching the feature off hands the groups back to PIM.

## 3.0.74 -- 2026-11-10

- Every PIM job now writes a short liveness line every 5 minutes while it runs, naming what it is doing, so a run that is still working can be told apart from one that has died.

## 3.0.73 -- 2026-11-10

- The Support SQL access step no longer asks Graph for an extension of less than 5 minutes, which Graph refuses and which showed as a failed step. A test of the AI assistant commit tool reads the file the code moved to.

## 3.0.72 -- 2026-11-09

- The installation report no longer marks the documentation job identity as non-standard

## 3.0.71 -- 2026-11-09

- Access reviews are read by the engine; the web app holds no access-review right (AR-ENGINE-1)

## 3.0.70 -- 2026-11-09

- Support access to the database is time-limited: while a support session is open, the Invardia Support app is a member of the database administrator group only until the session ends (at most 24 hours), and support never holds a standing membership. A guard never holds back an update: Strict mode only lowers the solution's own change limits.

## 3.0.69 -- 2026-11-09

- The Manager reads the directory with the narrowest rights: it keeps only basic user and group-membership reads and Reader on its own resource group; every other directory fact it shows is read by the engine and shown as of the last engine run. The Installation documentation job runs as its own standard identity. The job rename step works at installations with a private database

## 3.0.68 -- 2026-11-09

- The job rename step: each PIM job can be re-created under its standard name, running as the same identity, proven by one run before the schedule switches to it; nothing is switched or removed before that proof

## 3.0.67 -- 2026-11-09

- Identity move follow-up: every setup check, fix command and grant uses the identity each app or job signs in as; a re-run of a setup or repair script keeps that identity; screens show a job as its role, its real name and the identity it runs as; no right is removed

## 3.0.66 -- 2026-11-09

- Mail after the identity move: the Manager names the identity the engine signs in as, a refused send prints one fix (the published Invardia command with the real identity, tenant and mailbox) and never a tenant-wide Mail.Send hint; the identity move never copies User Access Administrator or Owner to any role but the engine

## 3.0.65 -- 2026-11-09

- The identity move never copies the SQL admin group to any role but the database job, also without -NeedOnly; a new identity is created in the location its app or job already runs in, so a customer's "allowed locations" policy no longer refuses it (3.0.64 was tagged but never published -- its changes ship in this version)

## 3.0.64 -- 2026-11-09

- The identity move never copies the SQL admin group to any role but the database job, also without -NeedOnly; a new identity is created in the location its app or job already runs in, so a customer's "allowed locations" policy no longer refuses it

## 3.0.63 -- 2026-11-08

- The setup checks "Manager may start the engine after a change" and the engine job's self-reader read the identity each one signs in as (after the identity move) instead of the old system identity, so a moved install no longer shows them as missing

## 3.0.62 -- 2026-11-08

- The release scan found two code comments naming test installs; they are now generic (3.0.61 was tagged but never published -- its changes ship in this version)

## 3.0.61 -- 2026-11-08

- The identity move proves a job that updates itself (the updater) by the change it made as its new identity; the web front check follows no redirect and accepts the sign-in redirect as the API's refusal of an anonymous call; a setup step that waits on a customer support ticket reports "waiting for the customer" with the ticket number instead of a gap; an owner-approved exception lets one job keep its old identity, named in the identity check

## 3.0.60 -- 2026-11-08

- The update check now reads the permissions of the engine's own user-assigned identity when the job runs as one (no false "missing permission" after the identity move); the database job makes the web front's identity the owner of the sign-in tables and, only when asked, removes old database users that own nothing and hold no rights; the identity move of the web front now proves the hosted sign-in page answers and the API still refuses an anonymous call; the Manager finds the engine identity by its new name

## 3.0.59 -- 2026-11-08

- Community installations no longer fail the access review job every run: the scheduler starts that Pro job only when the edition carries it; the hybrid worker tests itself after each self-update and goes back to the previous version on its own when the test fails, recorded and shown on its heartbeat; the identity move copies only the rights each role needs, carries the updater app registration ownership and the sign-in front credential, and waits for directory and platform delays before it reads back; the engine User Access Administrator can be trimmed to the scopes PIM manages

## 3.0.58 -- 2026-11-08

- The updater now reads back its app registration ownership proof up to six times before saying it is not proven, so a slow directory answer no longer leaves the proof pending; an opted-in installation always builds the sign-in front at the version this release pins, never a newer shared version

## 3.0.57 -- 2026-11-07

- Every update now reports whether each identity the installation uses follows the standard name (id-pim-<role>) and whether an old identity still holds rights; a Key Vault created by the SMTP relay password script now has purge protection; the security pack lists the updater right to change only its own app registrations and describes the SQL admin group the same way throughout

## 3.0.56 -- 2026-11-07

- Pro-only pages and calls on a Community installation now answer one plain line (This is part of PIM Manager Pro. Your installation is Community.) with a link to invardia.com; the Pro page and route code has left the shared files, so the public Community release carries none of it; the Community edition is now licensed under the PolyForm Shield License 1.0.0, and the Pro terms ship only in the Pro package

## 3.0.55 -- 2026-11-07

- On a Community installation the updater owns only its own sign-in app registration, never a Pro registration in the same tenant

## 3.0.54 -- 2026-11-07

- PIM Manager app registrations are owned by the installation updater: every update checks and reports whether the updater owns them and proves it once with a harmless change it reads back, never adding itself or removing anyone; support adds the updater as owner and removes its own ownership only after that proof

## 3.0.53 -- 2026-11-07

- Taking a job identity out of the SQL admin group now reads the membership from the side of that identity, so a role-assignable group that hides its member list is never reported as already empty, and the removal uses a privileged-group removal on such a group, read back from both sides

## 3.0.52 -- 2026-11-07

- The public Community release no longer contains any Pro code, and a Community installation still installs, updates and runs as before; tenant preparation works in the Community edition; the downloadable v1 import script carries no Pro code; on a managed tenant, every update gives the pull job its own least-privilege database user and reports its database rights

## 3.0.51 -- 2026-11-07

- The database setup job can now run only its safe part (database users, role membership and grants, added only) while a PIM job is running; every other step still waits for the run to end, and the access procedure is re-signed only while no support session is open; an update no longer starts the full database setup job while a PIM job is running, it waits for a later run

## 3.0.50 -- 2026-11-06

- Three security findings (live access that differs from your definitions, new privileged roles or groups nobody manages, and the break-glass emergency override being switched on) now also reach Invardia support as alerts, so support sees them without waiting for you; each update run reports its stages to Invardia, and every status report says which PIM jobs are running and for how long, so support can tell a long job from a stuck one; a new installation starts at the sizes the fleet has learned (2 CPU / 4 GiB, 4 CPU / 8 GiB from 15,000 users) instead of starting small and being raised later; a resumed install never reuses the package of another version; settings pages store only the values you set yourself

## 3.0.49 -- 2026-11-06

- An update no longer waits only 20 minutes for a long active-assignments snapshot on a very large tenant: it waits up to that job's usual length (at most 3 hours); the snapshot shows progress every 5 minutes; a run is called hung only when it is far past its usual length and silent, and it is never stopped.

## 3.0.48 -- 2026-11-05

- Right after new permissions are granted, the database job and the support access no longer show as missing or stay blocked while the sign-in token refreshes: a membership that cannot be read yet is shown as not yet known, and a membership proven before keeps the support access working. The database least-privilege check keeps its result after the updater leaves the SQL admin group.

## 3.0.47 -- 2026-11-05

- Setup and every update now add PIM's database job identity to the SQL admin group themselves (through an active PIM-for-Groups assignment, permanent where the group's policy allows it), read the membership back before the database job starts, and renew a time-limited assignment before it ends. Right after a new membership, a refused database sign-in is shown as waiting for the sign-in token to refresh, not as a failure.

## 3.0.46 -- 2026-11-05

- Updates are checked every 15 minutes on every ring by default, so an approved version reaches an installation within minutes instead of at the next nightly window. The database's statistics are kept fresh: asynchronous statistics updates are switched on and the tables PIM changes in bulk get a sampled statistics refresh, so pages stay fast after large writes. The identity move starts the database job without overriding its definition.

## 3.0.45 -- 2026-11-05

- An update that is undone after its health check now says why (the check could not read the app, or the new version did not start) instead of an unclassified error. The tenant's enabled-user count is read a second time when it cannot be right against the total (for example while an on-premises sync is still writing).

## 3.0.44 -- 2026-11-05

- Updates no longer roll back a healthy installation when Azure's revision list times out: the health check reads the app's current revision directly. A private installation's build pool is always made again after a tier change, also when Azure takes longer to remove the old one; a pool is created with one instance and then set to zero (Azure does not allow creating it at zero). Includes the 3.0.43 status-report rounds.

## 3.0.43 -- 2026-11-05

- Status reports to Invardia catch up within one cycle: after the heartbeat the uplink sends up to 5 rounds of 20 reports, at least 65 seconds apart (committed changes are still applied during the wait), and the heartbeat now says how many finished runs are still waiting to be reported.
- Released to the vendor's own and test environments only. Customer rings receive these changes with 3.0.44.

## 3.0.42 -- 2026-11-05

- Updates never change the database under a running PIM job: the updater waits up to 20 minutes for running jobs (holding the scheduled tick and pull), and otherwise defers as 'waiting' with nothing rolled; the support consent waits until the database job exists. A private install's build pool sits at 0 instances between builds and is scaled up only for a build (heartbeat reports it). A managing build releases its own build membership by default.

## 3.0.41 -- 2026-11-05

- The as-built document also reaches Invardia support directly from the installation (checked by size and SHA-256), so a private installation's document no longer needs outside access to its storage; Invardia support keeps read-only database access only, with admin rights only inside an open support session; a managing-tenant build removes its own temporary database admin membership when it finishes; the hybrid worker deploy script is one self-contained, hash-checked file; a new script moves each PIM component to its own identity, proving the new identity before any old right is removed.

## 3.0.40 -- 2026-11-05

- PIM Manager shows the environment name you keep in Invardia (mail subjects, exports, the System Documentation, the header and the browser tab), and keeps the last name it read when Invardia cannot be reached; a new installation gives Invardia support read-only database access only -- admin rights only during an open support session, never as a standing member of the SQL admin group or an owner of PIM's app registrations.

## 3.0.39 -- 2026-11-05

- The published documentation and code comments describe what is enforced, never how a protection could be got around, and a test keeps it that way; the database job counts as in place when its last run succeeded, also where the update may not read group memberships; the sign-in front is version 1.4.5 (wording only, no behaviour change).

## 3.0.38 -- 2026-11-05

- An installation that still runs the earlier support access module is brought to the current one first; time-limited admin access for support opens only on the current module.

## 3.0.37 -- 2026-11-04

- Every installation gets its own in-network database job, kept by the update, so no person needs database admin rights (the setup checks report it); Invardia support's database access follows your consent: read-only standing access, admin rights only during an open support session and for at most 8 hours; Settings > Copy & tools > Export and import a template (every row waits for review in Pending changes); an Azure role assignment asks for the longest duration the role's PIM policy allows at that scope; the README shows the Community install lines and points Pro to Invardia.

## 3.0.36 -- 2026-11-04

- Every installation gets its own in-network database job, kept by the update, so no person needs database admin rights (the setup checks report it); Invardia support's database access follows your consent: read-only standing access, admin rights only during an open support session and for at most 8 hours; Settings > Copy & tools > Export and import a template (every row waits for review in Pending changes); an Azure role assignment asks for the longest duration the role's PIM policy allows at that scope; the README shows the Community install lines and points Pro to Invardia.

## 3.0.35 -- 2026-11-04

- When the update cannot reach Invardia in time, the status now says so plainly (the next update run asks again; nothing changed) instead of an unclassified error.

## 3.0.34 -- 2026-11-04

- The setup checks report what is really in place: a job that can already read its own runs (granted by support, or inherited) is no longer listed as missing; the database access check no longer stops on the time-limited support access objects, so its result is current again; support database access counts as done when the read-only access and the time-limited admin path are in place (standing admin access no longer counts).

## 3.0.33 -- 2026-11-04

- Drift, alerts and pages never list a group PIM Manager does not define (a tenant's own groups and their owners were shown as drift); a private install can get a return route for your internal ranges through your hub firewall (made on a network PIM creates, named on the hand-off otherwise); a private install is never opened -- the build window and the mail sender's temporary firewall rule are refused on a private store.

## 3.0.32 -- 2026-11-04

- A new install uses the agreed names (ca-pim-web, ca-pim-engine, caj-pim-updater) and tags its resource group with product, ring, edition, hosting, tenant, owner and purpose; an existing install keeps its names.

## 3.0.31 -- 2026-11-04

- A private install no longer stops when it may not read or link a central DNS zone outside its own resource group: it warns and names the task for your network team, and goes on; a build pool left Failed by an earlier run is removed and made again; installer messages advise only safe changes.

## 3.0.30 -- 2026-11-04

- A private install checks that its image-build pool has a way out to the internet (a NAT gateway, a route through the customer's firewall, or Azure default outbound access) before it creates the pool, switches outbound access on for a subnet it creates itself, and names the customer step instead of creating a pool that would fail.

## 3.0.29 -- 2026-11-04

- The second approver (four-eyes) and the evidence / audit export are now part of both editions, Community and Pro -- core security is the same in both; the dialog for letting applications ask for access is shorter, with the tier rule under More info.

## 3.0.28 -- 2026-11-04

- A Community install's updater now builds the sign-in front image like a Pro one (the same core security in both editions), so an existing Community install can move off Easy Auth; the public release is checked to carry the sign-in front source at the pinned version; the private-network notes no longer say Community has no updater.

## 3.0.27 -- 2026-11-04

- Azure role assignments that a scope's PIM policy limits in duration now apply at the longest duration the policy allows (they failed with ExpirationRule before); with Power BI switched off and no Power BI rows, its prerequisites are no longer checked or shown; a workload prerequisite that only the portal can show now says first that Confirm (or Not used) closes it; a new install removes the old Easy Auth client secret once the sign-in front is live, and the secret clean-up waits for Graph and retries a busy answer once.

## 3.0.26 -- 2026-11-04

- Get Started: with self-approval on, the SuperAdmin who raised the break-glass list can approve it right in the step (it no longer says it waits for another SuperAdmin); the Templates preview banner names exactly where its switch is (Settings > Features & edition > Governance preview).

## 3.0.25 -- 2026-11-04

- Alignment fixes: the installer checks that the chosen Azure region accepts new resources before creating anything; a private install keeps its Key Vault private in every case; the PIM Manager address is reported to Invardia from the first update; every hand-over file is in the checksum list; the release check also uses Invardia's private word list; no script-signing text is left.

## 3.0.24 -- 2026-11-03

- Invardia's install view now shows the true state of every one-time setup step: the support database access and the database least-privilege steps are read through a new read-only database check (no extra rights), the engine refreshes its own permission check once a day, and the updater finds the tenant on its own -- so these no longer show "unknown"; install commands are shorter: the second line carries only the tenant, subscription, region and what you actually chose (no defaults, no empty values, no settings of options you did not pick); every release package that Invardia serves is checked for internal files (paths and content) before it is published; a private-network install now checks every private DNS zone it needs (including storage for the as-built report) before it creates anything, and names all missing ones at once; running the installer twice in the same PowerShell window no longer fails on an expired support session -- it signs in again; the Pro installer is ready to download its package from Invardia (it is handed out only once rings 2 and 3 carry this clean release).

## 3.0.23 -- 2026-11-03

- Every install now reports its one-time setup steps to Invardia (mail sender, private network, Support app rights, as-built storage and rights, sign-in front, SQL least privilege, engine permissions, the engine-start right, licence, update ring and more), each from a real check on every update run, so all installs can be kept the same; the as-built report storage is created private where a tenant policy forbids public access (instead of stopping the whole as-built setup every night), and a refusal there no longer stops the rest; the updater no longer says it could not check the engine permissions -- it uses the Manager's own recent check or says unknown; Update now: the 15-minute check asks Invardia once (with the licence) and updates at once on internal and test installs, and at a customer only inside the agreed update hours when the owner raised it

## 3.0.22 -- 2026-11-03

- Community installs get the same update retry: when the nightly updater gets no answer from Invardia (a timeout or a gateway error), it asks again after 30 s, 1 minute and 2 minutes before it records a failure; an admin's own update check still answers at once

## 3.0.21 -- 2026-11-03

- Updates no longer fail on a short Invardia hiccup: when the nightly updater gets no answer from Invardia (a timeout or a gateway error), it asks again after 30 s, 1 minute and 2 minutes before it records a failure; every other answer is final at once

## 3.0.20 -- 2026-11-03

- Manager access follows the person: each access entry is linked to the person's Entra object id, so each role stays with the person it was given to, and a renamed person keeps theirs; entries are linked automatically from the directory, and nobody loses access while that happens

## 3.0.19 -- 2026-11-02

- private network on the same two install lines: -PrivateNetwork with the same option names as SI and EPS (an existing VNet in another resource group, hub peering with the rights checked first, all private DNS zones linked to the hub when asked); the database and the registry are created with public access off and no firewall rule; the same two lines + -PrivateNetwork turn an existing public installation private

## 3.0.18 -- 2026-11-02

- one installer file for Community (GitHub) and Pro/Trial (invardia.com): one built-in line tells them apart, no -Edition in the command; the update ring defaults to 3; the Support app gets Troubleshoot access by default when it is named by its id (never found by name); -ViaSupportApp for an install run through the Invardia Support app; the GitHub installer is the built, self-contained file

## 3.0.17 -- 2026-11-02

- Trial and Pro installs ask Invardia for their licence by themselves right after the install (no approval needed for a trial); install with two lines, every setting a parameter, no answer file; the public release carries the sign-in front source; time-limited support database access with the customer's consent (SEC-92); the support job shows its end time in UTC on PowerShell 7

## 3.0.16 -- 2026-11-02

- Security and scripts. Every script published for customers now needs PowerShell 7 and lists its requirements: the role you need and the addresses it reaches (three named scripts that run in Windows PowerShell say why). The hybrid worker checks the signature and checksum of the PIM release on every install and update. The cloud updater takes its updates from the signed update service unless another source is chosen on purpose. The local PIM Manager opens with a one-time link. Access-request API keys and applications can be limited to named groups. Where a person must sign in, an application token is refused. The script PIM writes for a hub owner runs on its own again. More AI-assistant tools are listed in the public reference. The sign-in component is version 1.4.4.

## 3.0.15 -- 2026-11-01

- Hybrid worker on an Azure VM: only the system account, the worker's own service accounts and the service accounts of products registered on the same server can obtain a managed-identity token on that server; every other account is refused. The rule is applied by the worker's setup and its daily update, and removed when the worker is removed.

## 3.0.14 -- 2026-11-01

- Each installation now identifies itself to the Invardia update and licence service with its own lasting installation id, so its update key works only for that installation. The id is created once, kept across updates, and is separate from the anonymous telemetry id. Plus test and reference-generator fixes.

## 3.0.13 -- 2026-11-01

- Editions. The API and MCP reference page and API applications (scripts and services using the Manager API) are now part of PIM Manager Pro, like the AI assistant. The Free vs Pro page and the licence page list them. The PIM Manager page itself works the same in both editions.

## 3.0.12 -- 2026-11-01

- API and MCP. The API and MCP reference is now in the PIM Manager (Settings > API and MCP reference), shown for your own role, with a plain description for each route. New MCP tools: deciding and ending access requests, and the remaining read views (conformance, role permissions, commit history, permissions health, the config backup list). Scripts and services can now use the Manager API with an application your SuperAdmins add to a list, off by default: they can read, prepare changes and run jobs, and a person saves every change.

## 3.0.11 -- 2026-11-01

- Security hardening. Group requests made through the self-service API must be on the requestable-groups list, and Tier 0/1 requests always go to a person for approval. Baselines must be signed. The hybrid worker daily update comes through the signed update service. Self-service broker sign-in and PIN handling hardened.

## 3.0.10 -- 2026-10-31

- PIM Activator: your organisation can set a time of day that every activation ends by, on the Client onboarding page; A mail send right is never removed when Exchange does not report a scope's filter; A managed-tenant build no longer sets up the mail sender (your Exchange administrator does, under Get Started > Mail sender); Removing the hybrid worker keeps the server when another product is registered on it, and keeps it when that cannot be checked; The release record now says correctly whether the engine changed since the previous release

## 3.0.9 -- 2026-10-31

- Browser sign-ins in the setup and PIM Activator scripts no longer end with "This site can't be reached": the sign-in page answers every request from the browser until the sign-in is done, and for a few seconds after

## 3.0.8 -- 2026-10-31

- The installation no longer sets up the mail sender by default: no mailbox is created and the installing account gets no Exchange role -- your Exchange administrator sets it up afterwards (Get Started > Mail sender); Removing the hybrid worker leaves the server standing when another product's worker runs on it, and removes only PIM Manager's own part

## 3.0.7 -- 2026-10-30

- the monthly management report switch explains itself under More info and asks before it is switched on; the published code comments and examples use generic names only

## 3.0.6 -- 2026-10-29

- Pro: a management report as a PowerPoint, built under Reports > Management report from the sections and period you pick; a monthly report mailed to the people you choose (off by default); a report figure that cannot be read says so, never 0; the standalone support script comments are updated.

## 3.0.5 -- 2026-10-29

- PIM Manager installs in two lines with a browser sign-in, Community and Pro alike (Start-PimManagerInstall.ps1 -TenantId -SubscriptionId; Pro adds -EnrollmentKey); the Guards menu shows a red count when a guard holds changes for a SuperAdmin; the Departments grid no longer shows departments as blank rows; an Azure refusal that heals on the next run is no longer labelled group not role-assignable; after an update PIM Manager reports any engine permission the new version needs; the engine's Azure rights follow the scopes you define (granted at install and repair, never Owner); engine runs are skipped when nothing changed (a full check still runs every 4 hours); settings can be exported to and imported from a file; restoring a list setting keeps its keys; eligible group owners and a nightly demo reset are built in, both off by default.

## 3.0.4 -- 2026-10-28

- A group PIM Manager creates is recorded as its own straight away, so a scheduled run that starts while the creating run is still going no longer reports it as waiting for adoption (seen as failed jobs right after a new role is saved); the published support-script descriptions are updated; a check guards that every job start sends no container overrides (the Azure Container Apps change that needs extra rights for those)

## 3.0.3 -- 2026-10-28

- The public code has a short, clear folder layout: the setup scripts are all in tools\setup and the MSP samples in config\msp; the design notes describe behaviour only; the security pack says exactly what the self-hosted update path checks; a Community install's deployment plan shows the update ring it really gets

## 3.0.2 -- 2026-10-28

- Community: PIM Manager updates itself at night from the signed public release, or by hand with Update-PimCommunity, which checks the same signed release before anything changes; a single-tenant install no longer switches on MSP features; removed admins, groups and administrative units no longer show in reports, search or the Home counts; an update never jumps to a new major version on its own.

## 3.0.1 -- 2026-10-28

- A Community install can take an update that changes the policy baseline: Update-PimCommunity.ps1 passes -AcceptBaselineChange on; the multi-tenant setup scripts say they need PIM Manager Pro instead of failing in a Community install; a backlog push to Invardia

## 3.0.0 -- 2026-10-28

- PIM Manager 3.0 -- a new generation, with short version numbers from now on; the Community edition shows the Community logo in mails and printed reports, as the portal header already does, and Pro keeps the Pro logo

## 2.4.679 -- 2026-10-27

- When the engine has deleted a group marked for deletion, it also takes the row of that group out of PIM Manager, so the group no longer shows anywhere; the group-deletion counts and the removal-guard warning count only groups that still exist in Microsoft Entra ID

## 2.4.678 -- 2026-10-27

- Run now on the tenant-cache job runs in the engine, so it no longer fails with an Azure 403 or stores a shorter Azure scope list; a tenant list read that is partly refused keeps the fuller stored list; the managed-identity sign-in is retried after 2, 5 and 15 seconds; the coverage report is always saved, even when comparing it with the previous report fails; deleted admins, retired groups and removed delegations are hidden in the record grids, with a Show removed link; after Delete account the admin shows Marked for deletion until the engine has deleted it; an account delete waits until its group memberships are removed in the same run

## 2.4.677 -- 2026-10-27

- Changes that are staged but not committed show as a red count on Pending changes in the menu, so nobody misses that nothing happens until they are committed

## 2.4.676 -- 2026-10-27

- Deleting a group while group deletion is switched off is refused with what to do (it used to commit and then nothing happened); the Administrator accounts grid has a Delete account button; Delete account on an on-premises AD admin says at once that PIM does not delete AD accounts and what to do instead (it failed with an empty reason)

## 2.4.675 -- 2026-10-27

- The Access map no longer shows deleted admins, retired groups or removed delegations: it draws only what is granted

## 2.4.674 -- 2026-10-27

- A one-off fault of the managed-identity sign-in endpoint no longer fails a job run: PIM tries again (after 2 s and 5 s), and when it still fails the run record names the endpoint answer and reads as a transient (pim-eng-0107), not a product defect.

## 2.4.673 -- 2026-10-24

- Nightly update: a part that is already on the new version is no longer written again, so a healthy installation is no longer reported as not fully updated

## 2.4.672 -- 2026-10-24

- Groups: a group that has a name defined in PIM Manager but was not created by it waits until an administrator adopts it on Jobs > Engine logs and errors (code pim-grp-0105); Engine logs page: the Copy button confirms reliably

## 2.4.671 -- 2026-10-23

- Tier impact report: the tier comes from the tier marker and the level is shown in its own column; Support page: an About card with the Invardia legal line; Nightly update: a build whose upload to the registry failed on a network or registry fault is retried once, and a second failure is reported in plain words; SQL auditing: new and existing installations audit security events (sign-ins, schema and permission changes) to their own Log Analytics workspace, kept 90 days.

## 2.4.670 -- 2026-10-23

- Plain screen texts: a held policy change set names each rule in words (for example Maximum activation duration, Approval to activate) instead of its Microsoft Graph rule id; the Guards page and the Features cards show names instead of internal ids; the Workload templates page no longer names an internal file path or says one-click, and says the packs come with PIM Manager; the Drift note says plainly what the read-only check script finds. No behavior changes.

## 2.4.669 -- 2026-10-23

- Clearer, accurate screen texts: the Approvals page says a SuperAdmin can allow self-approval; the Approve all dialog says each held policy change set is approved for its exact plan only; the break-glass list says it exempts an account from every revoke, disable and offboard path; guard names no longer show internal reference numbers; the Drift note says what the stray-object sweep finds; Settings shows plain names instead of internal ids; the Community vs Pro page says permission templates are imported in the portal. The Entra roles reference template pack is named PIM Manager reference set. No behavior changes.

## 2.4.668 -- 2026-10-23

- Offboarding by one administrator: an administrator can now delete an admin, remove an admin from PIM, or disable or offboard one at once directly; a second administrator approves only for a sensitive (privileged, tier 0) admin, a break-glass account, or when the Pro second approver is switched on. Deleting is always done by a person, never automatically, and every such action is in the audit trail. Levels L0-L9: the Home view and the per-level count now include levels L6-L9 (Azure levels follow the management-group layer); an L7 group was counted as L1 before. The GitHub README is now a short front door that links to the documentation on invardia.com; the long design and feature files stay as engineering notes.

## 2.4.667 -- 2026-10-22

- PIM Activator without Intune: Deploy-PimActivatorClient.ps1 (the install for PCs and servers without Intune) now takes the same settings as the Intune Remediation -- the auto-activation cap (e.g. at most 3 groups), the bulk confirm threshold and the group / Entra role / Azure role name filters -- and writes the limits for both the production and the test extension, so the two behave the same; the PIM Manager shows that command with the settings filled in, and the Edge for Business step tells admins that a new Edge profile gets the extension once it is signed in with the work account. The signed-request check (off by default) runs as designed when it is switched on. Three outdated test checks were brought up to date.

## 2.4.666 -- 2026-10-22

- Set-PimSigninFrontSqlState.ps1 (a private installation moved onto the sign-in front: the front's place in the database, run from inside the network) is now a published support script with its own documentation page, its line in the security pack and a -WhatIf preview, like every other published script.

## 2.4.665 -- 2026-10-22

- A one-off network error on an Azure or Graph call (for example 'Cannot assign requested address') no longer fails the nightly update or a job -- the call is tried again up to three times (5, 10, 20 s); a request that may already have run is never sent twice.

## 2.4.664 -- 2026-10-22

- A PIM Manager behind the sign-in front is no longer reported as undersized at the end of an installation and in the System Documentation -- the size check now leaves room for the sign-in front, as every resize already did, and the report reads the PIM Manager container instead of the sign-in front.

## 2.4.663 -- 2026-10-21

- A new installation no longer stops at building the PIM Manager image (Azure refused it: MissingApiVersionParameter) -- the registry API version is now fixed in the code, so it is sent whichever script loaded the build library first.

## 2.4.662 -- 2026-10-21

- A new installation from the website now ends on the shared sign-in front with its own Key Vault, its sign-in state in its own database and an access token to the PIM Manager -- never on Easy Auth. The installation can also run as the Invardia Support app: the administrators come from the answers and the database admin is a group, so no person has to sign in. Dates in the PIM Manager, the access-request portal and the Activator popup are shown as yyyy-MM-dd HH:mm in local time, never in the browser's US format.

## 2.4.661 -- 2026-10-21

- Creating a direct group now asks Role-assignable after the permission groups are picked, and a group that reaches an Entra ID role is always role-assignable (No is no longer offered), so it can no longer fail at Commit. Telemetry cause details carry no token-like text, so Invardia accepts the cause fields.

## 2.4.660 -- 2026-10-21

- Creating an admin now links it at once: a consultant to its external company and internal department, an internal admin to its department. The mail-sender setup reuses an existing send scope instead of failing. Every browser sign-in in the setup scripts works when localhost means IPv6, and an Azure Arc or VM machine identity no longer stops a sign-in.

## 2.4.659 -- 2026-10-21

- Sign-in front 1.4.2: the app gets an access token for its own API (fixes 1.4.1, where that mode sent people back to the sign-in), and a session no longer ends after about an hour because the silent token refresh failed.

## 2.4.658 -- 2026-10-21

- Sign-in front 1.4.1: fixes 1.4.0, which failed on Linux (every request 500); keeps 1.4.0's access token, sessions and keys that survive updates, and small cookies. Support scripts: a private SQL server reached from inside the network needs no firewall rule; an Arc or VM machine identity no longer stops a sign-in; the browser sign-in works when localhost means IPv6. New: Set-PimSqlLeastPrivilege.ps1.

## 2.4.657 -- 2026-10-21

- Sign-in front 1.4.0 pinned: the app gets an access token for its own API instead of the ID token, sessions and keys survive restarts and updates (kept in the install's database, keys protected by its Key Vault), and old sign-in cookies can no longer block a sign-in; an install's front moves only once its database and key are prepared; scripts no longer mistake the sign-in front for the Manager (rollback, version read, host names).

## 2.4.656 -- 2026-10-21

- The heartbeat now reports how people sign in to the Manager (sign-in front and its version, Easy Auth, or none); the move to the sign-in front waits for a running update before it changes the app.

## 2.4.655 -- 2026-10-20

- Sign-in front 1.2.1 (opt-in installs only): pages load behind the front again, and the hourly silent sign-in refresh no longer signs a page out

## 2.4.654 -- 2026-10-20

- Large tenants: the active-assignments list now re-reads only groups that changed (full read weekly), instead of every group every 2 hours

## 2.4.653 -- 2026-10-19

- A scheduled run that Azure stopped before it finished now shows its own error code and explanation, instead of unrecognised failure

## 2.4.652 -- 2026-10-18

- An update that has not reached every app yet, and a missing Pro licence, now each show their own error code and explanation

## 2.4.651 -- 2026-10-18

- Every mail sender of PIM Manager is now named "PIM Manager" -- no "(notifications)", no environment part (new installs, and existing ones once renaming is on)

## 2.4.650 -- 2026-10-18

- The counts PIM Manager reports to Invardia for "active assignments" and "role assignments outside PIM" now count role assignments only (Microsoft Entra roles and Azure roles); members of groups under PIM for Groups -- at schools by far the largest part -- are no longer counted as role assignments (they stay visible per kind in the security overview)

## 2.4.649 -- 2026-10-18

- PIM Manager reports to Invardia whether the Invardia Support app still has its database access (read from the app's own side, "unknown" when it cannot be read); PIM never removes that access -- a test now fails the release if any code could; the setup check of that access no longer misses it when Microsoft Graph hides the app from the group's member list; an update retries an app or job whose request was lost on the network instead of reporting it out of date; moving the web app onto the sign-in front waits until the new version is the one serving before Easy Auth is switched off

## 2.4.648 -- 2026-10-18

- Behind the shared sign-in front the PIM Manager web app now keeps at most 3.75 CPU / 7.5 GB, so the app and its sign-in front together stay within what Azure allows (moving to the sign-in front was refused before, and rolled back by itself); the update never raises the Manager past that; the published mail-sender setup script loads nothing from its own folder

## 2.4.647 -- 2026-10-18

- For the four hours after an update that changes the engine, PIM Manager reports to Invardia every 15 minutes instead of hourly; the header shows "Ring N - Pre-release (name)" while an install runs an early (wave) version; each engine area is tracked as Testing or Stable after a change (sent to Invardia only once switched on); support can read and answer Invardia's release review from a script; new installs can take the new short resource names when that option is chosen, existing installs keep their names; the update can rename the display names people read to "PIM Manager" once that option is switched on; a setup check decides the web app's permissions by its role, so a renamed web app can never get the engine's permissions; every change made in PIM Manager can carry the signed-in user's own sign-in proof and the engine can check it before it acts (off by default; a report-only mode comes first); PIM Manager can sign in without a stored secret through a shared sign-in front (off by default, moved environment by environment); the update builds the sign-in front's image for an install that is moved to it; four test checks were corrected

## 2.4.646 -- 2026-10-18

- An install whose database has no public network access moves to the least-privilege database model by itself: its updater starts the install's own in-network database job, first the additive step, then (at least 12 hours later and only after the engine jobs ran clean) the step that takes the broad database roles away, proven as each identity and undone by itself if the proof fails; a run the product stops on purpose (an update, a stop during an update, a Manager restart) is no longer reported as a problem; a failed Azure role lookup gets its own error code (pim-az-0110) and is retried on the next run instead of being reported as unrecognised; the updater watchdog judges only full update runs, so the 15-minute update checks can no longer hide a failing nightly update; every engine run report names the engine areas that ran clean and the first one that failed; the standalone support scripts no longer warn about the missing demo module

## 2.4.645 -- 2026-10-17

- Mails are easy to read on a phone (no tables, a topic line per item, summary first); the updater can be told to update now (ring 0 first); community installs can take the least-privilege database model; every install gets the empty demo tables on its next update; 7 more telemetry counts and an administrative-units domain; the Active assignments page opens fast on a large tenant

## 2.4.644 -- 2026-10-16

- One refused telemetry field no longer holds back all others; the 8 status fields are on by default; a database grant already in place is never reported as refused; a fresh install no longer logs a failed table create; the approval mail can carry the fix list

## 2.4.643 -- 2026-10-16

- A Community install never asks Invardia for a Pro licence; new installs get the least-privilege SQL model from setup; 12 more telemetry counts (activations, pending approvals, standing privileged access, expiring, drift, convergence)

## 2.4.642 -- 2026-10-16

- Uplink refusals now name what Invardia refused (record, job, status, reason); the updater grants the as-built reader only through the signed procedure and its log names who converged database access

## 2.4.641 -- 2026-10-16

- The hourly status tells Invardia which release wave the install is in and when a new release is being watched more closely, on every install

## 2.4.640 -- 2026-10-16

- The updater retries a licence read that fails once and names the real cause, instead of reporting that no licence is installed

## 2.4.639 -- 2026-10-15

- A failing job reaches Invardia before its alert mail, and the mail names the error code with a link to its page; no alert mail for licence gaps, throttling or problems already fixed; a long silent step is no longer mistaken for a stopped run; the engine and the portal run without the right to change the database structure; releases report which parts they change

## 2.4.638 -- 2026-10-15

- Every problem a job reports now carries a stable error code and its cause, so support knows the fix before you call (switch: Send error codes and causes to Invardia, on by default; Pro installs with an install key)

## 2.4.637 -- 2026-10-15

- A SuperAdmin can cancel a running engine run from the Jobs page (final, never resumed); a run that makes no progress for an hour is reported while it keeps running; the managed-tenant pull and the publish see at once when an earlier run has ended; after an update, a run still on the old version is stopped and runs again on the new one

## 2.4.636 -- 2026-10-15

- Every job now runs with the maximum run limit of 7 days, set at install and raised on every update: a long run on a very large tenant is never cut short, and the engine no longer plans its work to fit one hour

## 2.4.635 -- 2026-10-15

- The documentation inside the portal and the security review pack describe the full design (no gaps list); the as-built reader is set up through the signed access procedure

## 2.4.634 -- 2026-10-15

- Least-privilege SQL access procedure v2, proven on real SQL: the state is read inside the signed procedure, every role is created owned by dbo, a new role never needs rights the updater lacks

## 2.4.633 -- 2026-10-15

- Settings > Documentation: the product documentation now ships inside the portal (also on private-network installs); least-privilege SQL access (per-component roles through a signed procedure) converges on every update; the System Documentation expects the web app to run without schema rights

## 2.4.632 -- 2026-10-14

- Docs: the 2026-10-14 night handoff (no code change -- proves the update path and engineChanged=false)

## 2.4.631 -- 2026-10-14

- Security headers on every Manager page and a test that every page needs sign-in; the Manager starts without the right to change the database schema (framework 12.11f CR8); GuardMode as an object while Strict; release calls read the state back after a server error and engineChanged can be switched off (12.22)

## 2.4.630 -- 2026-10-14

- Guards: Strict for 24 hours after an update that changes the engine -- every guard with a number uses half its limit, a SuperAdmin can end it early (framework 12.11b CR4); the data-quality check and its daily mail are removed (100.151)

## 2.4.629 -- 2026-10-14

- Resource names read from the install record, today's names the default -- existing installs unchanged (framework 12.11c CR5 step 1); the publish call says whether the engine changed (12.11b CR4)

## 2.4.628 -- 2026-10-14

- Mail subjects in one format: [environment] severity: what happened [PIM Manager] (framework 12.11a MAIL-3); the environment name on the heartbeat; discovery remembers reported items in SQL (no repeat mails); the data-quality check compares like with like; the licence request proves the held licence (CR8 B2)

## 2.4.627 -- 2026-10-14

- Power BI: one setup line (a person signs in) adds PIM Manager to the workspaces it manages; the engine then adds the PIM groups itself through the Fabric workspace API (add only)

## 2.4.626 -- 2026-10-14

- A run record lost when two engine runs collide is kept and saved again (no more false failed mails); one lost record is reported as interrupted (RUN-NO-RESULT), never as failed

## 2.4.625 -- 2026-10-14

- Power BI: a refused admin-API call now shows Power BI's own answer first, so the reason is never cut off

## 2.4.624 -- 2026-10-14

- Switch dialogs in plain words (one calm line, details behind More info); break-glass changes can be self-approved when self-approval is on; the hybrid worker is a feature you switch on (off by default); Guards say Protecting / Holding back changes; no more overdue noise on Jobs; Power BI workspace roles through the Power BI admin API (add only), with a one-time Fabric Administrator grant in the workload prerequisites script

## 2.4.623 -- 2026-10-13

- Alert mails rewritten to the Invardia format (environment name first, calm summary, facts, plain cause + fix, one button, technical details only at the end); Power BI workspace not found has its own failure class; setup-script comments use generic names

## 2.4.622 -- 2026-10-13

- Initialize-PimMailSender: a refused Exchange step now prints Exchange's own reason (it printed only 400 Bad Request)

## 2.4.621 -- 2026-10-13

- State column on every Access-view list (accounts + groups, problems first, colours, a queued new account never red); Deleted admin rows whose account is gone leave the plan (no create=2); AD-right notice for older hybrid installs; adoption counts in the identified heartbeat; reconcile says Left alone; AD clean-up times in local time (no UTC)

## 2.4.620 -- 2026-10-13

- Heartbeat counts: usersTotal (all users incl. disabled and guests) and usersDisabled for Invardia's dashboard; the framework uplink client keeps 40 count keys (was 10)

## 2.4.619 -- 2026-10-13

- Code reviews 2026-10-13: an account delete acts once on the pinned account; deleting and revoking follow scope + level everywhere; a sponsor proposes, someone with permission approves (never self); MSP central admin delete with the managing tenant SuperAdmin approval, one per run; managed-tenant withdrawals held on the Guards page above the customer limit; every hold has a SuperAdmin release; bulk-revoke and admin-delete limits on the Guards page; mails show the environment name, never a bare tenant id

## 2.4.618 -- 2026-10-13

- Batch 2026-10-13: SuperAdmin approval for guards (counts, Guards page), AD sync never removes on a doubt, revoke rule by scope and level, group states + one remove/delete dialog, list menu on every list, settings sweep + two protection switches, AD clean-up and server groups approved in batches, retry after a create, sales designer pack, private-database support job

## 2.4.617 -- 2026-10-13

- Group deletion has a switch: Settings > Approvals & policy > Group deletion, for a SuperAdmin, with a confirmation that says how many groups will be deleted; the texts that pointed at a menu that does not exist point at it; a group marked for deletion shows as waiting to be deleted, with the reason

## 2.4.616 -- 2026-10-13

- Invardia Support keeps its access to the database: when a Support app is named, the install gives it its own database user and adds it to the SQL admin group, the end-of-install check says whether that is in place, and one script (Grant-PimSupportSqlAccess.ps1) gives an existing installation the same

## 2.4.615 -- 2026-10-13

- Active assignments on a large tenant: the assignments are stored as rows in a table and written in batches, so the snapshot no longer times out, and the list asks for one page at a time with search, filters and sorting done in the database

## 2.4.614 -- 2026-10-13

- An assignment to a group that is retired or not defined is refused when you commit it, with the row and the two ways out, and a group cannot be retired or removed while assignments still name it; the Power BI prerequisite names the group and the one identity that must be in it and checks the membership itself; a workload PIM Manager could not read is never counted as ready

## 2.4.613 -- 2026-10-12

- Status reports say who has to act and how to solve it: every report carries an outcome (ok, warning, held, failed) and who acts, a configuration problem carries its solution in plain steps, the status report goes every hour with the setup checks and the role of the installation, and every update run is reported

## 2.4.612 -- 2026-10-12

- The installer and the updater set the Manager web app to 4 CPU / 8 GiB and the database to S3 themselves, and an update keeps a size that was set; the tests of a release stop at 10 minutes and name a hung suite

## 2.4.611 -- 2026-10-12

- Active assignments on a large tenant: a stored read that cannot be loaded says so instead of no snapshot yet and starts no new read of the tenant, the page asks only for the state while a read runs, and repeat loads are served from memory; alert mails are one short table: customer, environment, solution, who acts, status, problem, what to do, the findings one per line, when, and where to get support

## 2.4.610 -- 2026-10-12

- Alert mails are one short table: customer, environment, solution, who acts, status, problem, what to do, the findings one per line, when, and where to get support

## 2.4.609 -- 2026-10-12

- Discovery and gaps opens on Status = Gap; Stage and Ignore both count gaps, and one line says how many of the gaps shown are selected and how many groups and roles that creates

## 2.4.608 -- 2026-10-12

- Discovery and gaps opens on Status = Gap; Stage and Ignore both count gaps, and one line says how many of the gaps shown are selected and how many groups and roles that creates

## 2.4.607 -- 2026-10-12

- Discovery and gaps opens on Status = Gap; Stage and Ignore both count gaps, and one line says how many of the gaps shown are selected and how many groups and roles that creates

## 2.4.606 -- 2026-10-12

- An installation that existed before the Policies step in Get Started gets no reminder mail for that step -- the step stays open on the page; a new installation gets the normal reminder

## 2.4.605 -- 2026-10-12

- The heartbeat says which guards hold something right now and a cleared guard is reported, so the status at Invardia follows the installation; with everything since 2.4.600: the policy page shows the recommendation, External companies saves from the row, the New admin wizard asks where the mail goes, Delegation overview and Access map scroll, Discovery and gaps is one page under Access, and the menu shows a number only for an error or a blocking approval

## 2.4.604 -- 2026-10-12

- Discovery and Coverage are one page, Discovery and gaps, under Access, with Ignore and Bring back for each gap and a plain block for a workload that was not read; the menu shows a number only for an error or a blocking approval; the Microsoft default can be chosen for group policies as well as Entra roles

## 2.4.603 -- 2026-10-12

- Delegation overview and Access map: the board scrolls on its own above the detail panel and nothing is hidden behind it; the panel list scrolls inside the panel with its buttons always visible; the Delegation overview panel can be collapsed to one line

## 2.4.602 -- 2026-10-12

- New admin account: the wizard asks where the admin mail goes -- forwarding to the owner office address is on by default and the address is required, so the Temporary Access Pass reaches the admin the first time

## 2.4.601 -- 2026-10-12

- External companies: the button of an open company row is Save and it saves at once; after a save the list shows the saved values without reloading the page

## 2.4.600 -- 2026-10-12

- The menu shows a number only for an error or for something that waits for a person; warnings such as gaps, validation warnings and policy settings waiting for a choice are listed on their page and put no number or dot in the menu

## 2.4.599 -- 2026-10-12

- The Policy settings page and the Get Started Policies step always show the PIM Manager recommendation (the template value); Keep current can be chosen before the tenant values are read and fills in by itself

## 2.4.598 -- 2026-10-12

- You decide every policy setting: PIM Manager changes no policy on its own -- per setting you choose Microsoft default, PIM Manager recommendation or Keep current on the new Policy settings page and in Get Started, with a quick selection for all settings behind a typed confirmation; every change that follows waits for a SuperAdmin to approve it; in an MSP setup the managing tenant's choices are the default and a managed tenant can choose differently; a held removal plan that is no longer wanted clears by itself on the next run

## 2.4.597 -- 2026-10-12

- A Get support button opens a support ticket at Invardia from PIM Manager, with everything shown and editable before it is sent; the installation checks the administrators before anything is created, remembers the licence file on a resume and closes the temporary database firewall rule it opened

## 2.4.596 -- 2026-10-11

- Held policy change sets show the same on every page and a SuperAdmin approves them; audit rows say what changed in plain words; the Reports page shows the true last sent and next run; warnings and open setup steps are amber; the PIM Activator app needs no user assignment; the as-built document fits the page; the licence command is two lines; a failed deployment check sends its alert at once again

## 2.4.595 -- 2026-10-11

- Many policy changes in one run wait for approval again, and a SuperAdmin of the tenant approves them; warnings are shown amber, not red; the Guards page no longer shows a run counter; the Demo mode card appears only in a demo environment; a licensed install is no longer told it updates like the Community edition

## 2.4.594 -- 2026-10-11

- Guards: only changes that cannot heal are held for approval (weakening policy changes, mass removals and disables, the last Global Administrator, the last SuperAdmin); large policy alignments and convergence gaps are warnings in one daily Data quality alert mail; setup: a refused tenant-root grant shows only the published script

## 2.4.593 -- 2026-10-11

- Fix texts: the script's 'What does this script do' link is a line under the command (outside the copy block) in plain text, and its own docUrl field in install events; the Licence page and Set-PimLicense never mention az

## 2.4.592 -- 2026-10-11

- Graph view + Access map: the board keeps most of the screen and the page scrolls (the detail bar no longer covers it); 'Back to overview' is a prominent button

## 2.4.591 -- 2026-10-11

- Installer: Azure rights inherited from a management group (e.g. Contributor + User Access Administrator at the tenant root) are counted -- the preflight no longer asks for Owner when they are there

## 2.4.590 -- 2026-10-11

- Installer: a new tenant's hosting step no longer fails with 'Login failed' at SQL -- the SQL sign-in is made after the new SQL server's admin is set (each step gets a refresh token, not a pre-minted SQL token), and a refused login is retried for about two minutes

- Script commands: every command PIM Manager shows to run a published script is now two lines -- download the file, run it. No checksum, signature or comment lines in the copied block; the "What does this script do?" link sits next to it, and SHA256SUMS.txt plus the signatures stay published for anyone who verifies.
- Install check: every fix it suggests is an Azure portal step or a published script -- no Azure CLI commands.

## 2.4.589 -- 2026-10-11

- Telemetry that is not delivered shows as a warning (Jobs page + one daily alert) instead of green; the install check verifies the scheduler and telemetry; a managing tenant allows a new managed tenant's network within minutes (silent check every tick); an update before the install key is claimed waits instead of failing; script commands are two lines.

- Updates: an update run that starts before the engine has claimed the install key (the first minutes after an install) now shows "waiting for the install key" and ends successfully, with no failure reported; the next run carries on. No key a day after install, or a refused claim, shows as a warning pointing to Settings > Licence.

- MSP: a newly enrolled managed tenant is allowed on the managing tenant's bundle store within minutes -- every engine run on the managing tenant asks Invardia whether a managed tenant changed and allows its new network at once (silent when nothing changed; the daily enrolled-tenants job stays the full reconcile). On the managed tenant, an install whose network is not allowed yet completes with a "waiting for the managing tenant to allow this network (usually within 5 minutes)" follow-up instead of failing, and the pull job retries on its own.
- Telemetry that does not reach Invardia is no longer shown green: the `uplink` job run is a WARNING (amber) with the reason -- Invardia's refused field list, the transport error, or "no install key stored -- telemetry is anonymous" on a licensed install -- and raises the job alert at most once a day. The end-of-install check now reads back that scheduled jobs are on, the tick has run, and telemetry was delivered (a warning, never a failed install). The scheduler's setup report names the tenant's managing / managed role again.
## 2.4.588 -- 2026-10-11

- Managed-tenant install: the downlink job no longer refuses because the as-built job has its own identity (it never picks id-pim-asbuilt or id-pim-sql-*) (a managed-tenant install).

## 2.4.587 -- 2026-10-11

- Install fixes from a live managed install: a resumed install is not refused by its own ring gate; a failed side step no longer rolls a healthy app back; under Invardia's installer a failure prints one sentence, the fix and one resume line; no az commands in fix texts.

- Installer: a failed step in a guided / Invardia-bootstrap install is told in three parts only -- what failed and why, the fix when known, and the one resume command; no internal resume line and no list of manual steps on a failure (those print after a successful install).
- Setup: a failed side step (updater, access, alerting, ...) no longer rolls a healthy Manager and engine job back to the previous version; a rollback happens only when the rolled app itself fails its health check.
## 2.4.586 -- 2026-10-11

- Setup retries a dropped connection (HTTP 0 / transport error) on Azure reads and writes up to 3 times instead of stopping the install (a managed-tenant install).

## 2.4.585 -- 2026-10-11

- Installer: the printed resume command works in a fresh window (under Invardia's bootstrap: Install-Invardia -Resume -InstallId; otherwise the installer's full path).

## 2.4.584 -- 2026-10-11

- Installer: Azure SQL always uses a sign-in made after the new SQL server's admin is set (the handed-over token predates it -- a managed-tenant install, Login failed).

## 2.4.583 -- 2026-10-11

- As-built job runs as its own user-assigned identity (database user made without Graph); the updater no longer re-rolls a job it just moved and waits out a busy job.

- **As-built job fixed for existing environments.** The as-built job now runs as its own user-assigned identity (`id-pim-asbuilt`), so the nightly update can create the job's database user without directory permissions -- before, the job could not sign in to the database on environments the update had set up. An existing job is switched to the new identity on the next update. The update no longer reports the as-built job as "not fully updated" right after moving it to the new version, and a job that is still applying a previous change is retried after a short wait. If the job cannot sign in, its log names the fix. Upgrade note: an Owner of the resource group runs `Initialize-PimHostingAccess.ps1` once so the new identity may write the as-built PDF (the update log says so until then).
## 2.4.582 -- 2026-10-11

- Export every view to PDF and Excel; company and environment name hidden on the dashboard by default; impact counters; demo mode for demo environments; private downlink by approved private endpoint; hybrid worker: PowerShell 7 SQL step, private SQL, hub gateway peering, Remove-PimHybridWorker.

- **Managed-service pairs can move to a private path without network peering (built, not yet proven live).** With `crossTenantPrivateEndpoint` in both build configurations, the managed tenant's build creates a private endpoint in its own network to the managing tenant's bundle store and publishes the name in its own private DNS zone; the managing tenant's build approves only the managed tenants it lists (matched by subscription, never "approve all"), and removes a reader's public rule only after that reader's pull was proven over the endpoint. Public network access is disabled once every reader is private. Where the other side's administrator has to act, the build stops (exit code 10) and prints the exact command; resume with `-From`. REST only: no Azure CLI, no modules, no SAS, key or secret. The public-but-signed default is unchanged.
- **Hybrid worker: the open gaps closed.** The SQL grant now works under PowerShell 7 as well as Windows PowerShell 5.1 (one SQL helper; a PowerShell 7 transport failure is retried once in Windows PowerShell 5.1, the token passed on standard input). A private-only PIM database is reachable from the worker: the build links the existing `privatelink.database.windows.net` zone to the worker network and prints the conditional forwarder your DNS administrator adds on the domain controllers (PIM never writes AD DNS); the on-premises (Azure Arc) worker gets the same guidance. Domain controllers behind a hub VPN / ExpressRoute gateway: `-UseRemoteGateways` / `-AllowForwardedTraffic` check the hub's gateway, set gateway transit only on a hub-side peering PIM created, and print the hub owner's step otherwise. New `Remove-PimHybridWorker.ps1 -Target Azure|Arc` (plan first, `-Apply`) removes the worker and only what PIM's worker scripts created (they now tag what they build), never an Arc machine, and prints the Active Directory clean-up.
- Export any PIM Manager page that shows a table to PDF or Excel (.xlsx) from the new Export menu in the header -- exactly what the page shows, made in your environment, audited; the Dashboard and the new Counters overview hide the company and environment name by default (also in every export), and show impact counters (activations, eligible instead of standing, standing-access hours removed, engine changes, approvals, reviews, guard holds, tenants) with how each is counted.
## 2.4.581 -- 2026-10-11

- As-built document (PDF) in PIM Manager and on request through the Support app; hybrid worker on Azure Arc servers and one-command Deploy-PimHybridWorker; converting to private closes the public endpoints; clearer SQL region check and live sub-step progress; Graph grants retried while a new identity replicates.

- **Converting to private now closes the public endpoints too.** `Convert-PimToPrivate.ps1` turns the container registry's public network access off right after the check from inside the network, and refuses to do so (changing nothing) until the private build path is complete: an approved private endpoint on a Premium registry, the build pool running in your network, and the nightly updater pointed at that pool. With `-SqlPrivate` its last change turns the SQL server's public network access off with the new `Set-PimSqlPublicAccess.ps1` (`-Disable` / `-Enable`, plan first, `-Apply` to change), which refuses unless the server has an approved private endpoint. `-SqlPrivate` can also be added later to a finished conversion with `-Resume -Apply -SqlPrivate`.
- **No false alarm about Azure SQL on a new subscription.** When the Microsoft.Sql resource provider is not registered yet, the region check now says "Microsoft.Sql is not registered yet -- setup registers it in the prerequisites step; the region check for SQL runs then" instead of a warning that Azure SQL's capabilities could not be read. The prerequisites step checks Azure SQL in the chosen region right after it registers the provider and stops, before anything is created, if the region does not offer it.
- **Progress inside the long hosting step of a multi-tenant build.** The tracked install now shows each part of the hosting step as it happens (network and database, container image, Container Apps, database access and schema, notification mailbox, feature settings, sign-in, application rollout, updates ...) as steps named `hosting.<part>`, instead of minutes of silence.
- **config-msp/README.md describes the current multi-tenant build.** It shows how to build a managing tenant and its managed tenants with Invoke-PimMspBuild.ps1, a browser sign-in and an Invardia enrollment key, with two sample configuration files (managing-tenant.sample.json, managed-tenant.sample.json). The old sample for the retired central-file sync is removed.
- **As-built document, made inside your environment.** Settings > Copy & tools > As-built document downloads a plain A4 PDF of how this PIM Manager installation is configured: version, update ring, edition, network, endpoints, the administration model, reviews, alerting and the answer to each design-configurator question. It is rendered by PIM Manager itself (an open-source PDF library and font shipped in the image); nothing is sent anywhere, values that cannot be read are left out, and it never contains secrets, people, user names or object ids. A manual-start job (`caj-pim-asbuilt`) makes the same PDF for support on request: it lands in a storage container that accepts only Entra sign-ins (no keys, no anonymous access), is readable only by the Invardia Support app after you grant it with `Grant-PimSupportAccess.ps1` (new level `asbuilt`, also part of `troubleshoot` and `setup`; it can then start that one job and read that one container), and is deleted after 24 hours. Values PIM Manager uses because nothing was set are marked "(default)". **Upgrade note:** existing environments get the job, its storage and its database view from their next automatic update (also with a private database); an Owner of the resource group then runs `tools/setup/Initialize-PimHostingAccess.ps1` once to give the job its write right (the update log says so). New installs get everything from the deploy. The guided install can grant support the `asbuilt` level on its own.
## 2.4.580 -- 2026-10-10

- One sign-in through Invardia's installer: PIM accepts the access tokens Invardia hands over (checked: your tenant, a user, not expiring) and only opens the browser for what is missing.

- **One sign-in when you install through Invardia.** When Invardia's installer has already signed you in, PIM Manager's installer uses that sign-in instead of opening a second browser window. Each handed-over sign-in is checked first (your tenant, a person and not an application, more than five minutes left); one that does not pass is not used and you sign in in the browser for that part only, and a sign-in for a different tenant stops the installation before anything is checked or changed. The sign-in is held in memory only -- never written to a file, a log or the progress feed -- and the progress feed shows how you signed in.

## 2.4.579 -- 2026-10-10

- Convert a public environment to private with one command (Convert-PimToPrivate.ps1: plan, -Apply, -Resume, stops where your network team acts).

- **Convert a public environment to private with one command.** `Convert-PimToPrivate.ps1` runs the conversion guide's steps in order (safety copy, private registry, remove and redeploy internal-only, check from inside the network, optional custom name, optional private SQL) by calling the existing setup scripts. It shows the full plan first, signs in once for your tenant, remembers its progress so `-Resume` continues after a stop or a failure, and stops with exit code 10 where your network team must act (the hub side of the peering, and the check from inside the network before anything public is closed). Your data is never touched.
## 2.4.578 -- 2026-10-10

- Hub owner preparation script without the Azure CLI; custom host name: right DNS zone for nested names, PEM certificates, existing VNet links, -Remove; region step titled Azure services in the chosen region.

- **The hub owner's preparation script needs no Azure CLI.** The file `New-PimHubPrepareScript.ps1` writes for the owner of the hub network is now one self-contained PowerShell script: run it with PowerShell 7 (or Windows PowerShell 5.1) on any machine, without `-Apply` to see the plan and with `-Apply` to make the changes after a browser sign-in as the hub owner (a sign-in to another tenant is refused). It talks to Azure Resource Manager directly: the hub side of the peering, the optional rights for the deploy identity, and new: optional links from existing private DNS zones to the hub (`-PrivateDnsZoneName`) and the hub's tenant baked in (`-TenantId`). Safe to run twice; it never deletes anything.
- **Custom host name for the Manager: smarter DNS, PEM certificates and a clean undo.** The custom-host script now writes the private DNS record into the existing zone your name actually belongs to (the longest matching private DNS zone, so pim-manager.corp.contoso.local lands in contoso.local as pim-manager.corp), and never creates a zone. A virtual network that is already linked to the zone under any link name is left alone. AD DNS records are printed for your DNS administrator with the zone it assumed; -DnsZone sets it when the default is wrong. A Key Vault certificate in PEM format is converted to PFX in memory (PowerShell 7). On a public environment the script now always waits for -PublicDnsReady, also with -Dns None, instead of waiting 20 minutes for a certificate that cannot issue. New -Remove takes the name off again: binding, certificate, known host names and sign-in reply URL; it prints the DNS record for you to delete. The script's documentation now lists only the rights it really uses.
## 2.4.577 -- 2026-10-10

- The customer chooses any Azure region: setup checks before anything is created that every service PIM Manager needs is offered there and suggests the nearest region that has them; banners say PIM Manager; the install wizard no longer asks for admin prefixes.

- **PIM for Active Directory on your own server (Azure Arc), and one command to deploy the hybrid worker.** The hybrid worker can now run on an on-premises Windows server that is Azure Arc-enabled: it uses the server's Arc identity for the PIM store, Graph and the source store, needs outbound HTTPS only (nothing inbound) and keeps the same gMSA-only model. `Deploy-PimHybridWorker.ps1 -Target Azure|Arc` runs the whole deployment in the right order (plan first, stops for the Active Directory step and a new KDS key's 10-hour wait, continues with `-Resume`) and installs the worker through Azure run-command on both an Azure VM and an Arc server. Not yet proven on a live Arc server.
- **The PIM Activator shows the Invardia shield.** The extension's toolbar and extension-page icons are now the official Invardia PIM Manager shield instead of the plain blue "PIM" square (it takes effect with the next Activator package). Setup and deploy scripts now print "PIM Manager" in their console banners. The Manager header (per edition), favicon, access request portal and mail logo already use the official PIM Manager logos; a new check keeps every copy identical to the logo set.
## 2.4.576 -- 2026-10-10

- **You choose the Azure region.** PIM Manager can be installed in any Azure region -- the fixed list of three regions is gone, and so is the exclusion of France: where your data lives is your decision. Before anything is created, the installer checks that every service PIM Manager needs (Container Apps, Azure SQL with the Standard S0 database, Container Registry, Key Vault, Storage, Log Analytics and managed identities) is available in that region for your subscription. If something is missing it says exactly which service and suggests the nearest region that has them all.
- SuperAdmin reminders for open Get Started steps and approvals; environment links in the status reports and guard alerts; AD DNS records printed for you (PIM never writes your DNS); region check before anything is created; Manager close fix.

- **Support sees where your environment lives.** With an install key, the heartbeat now names the environment's addresses (the PIM Manager, and the access request portal, its API and the MCP server where you use them; https only, never an internal address or a query string), and each guard report links to the page where you act on it: Approvals for a held change set, otherwise that guard on the Guards page.
## 2.4.575 -- 2026-10-10

- No Azure CLI or PowerShell modules anywhere in PIM; old v1 code removed; slimmer container image; corrected public statements; customer fixes (access reviews, drift, mail layout, validator); Delegation overview with graph view.

- Custom host name and your own DNS: setup no longer changes your Active Directory DNS and no longer needs the DNS Server tools. It prints the one record to add (name, zone and address), with lines you can paste and a command to check it afterwards. It never adds a wildcard record and never creates a zone named after your domain. With an Azure private zone, setup only writes into a zone that already exists; otherwise it tells you what to create.
- **A reminder when something waits on you.** PIM Manager now mails your SuperAdmins one reminder listing everything that waits on them -- open Get Started steps, policy change sets held by the circuit breaker, approval and access requests, guard holds and releases, a break-glass change, staged changes a second administrator must commit -- each with a link straight to that entry. The first reminder goes out after 4 hours for an approval and 24 hours for a Get Started step, then daily while anything waits, and it stops by itself. Change or switch it off under Settings > Mail & alerting > Reminders: what waits on you; each person can switch either part off in Notifications. **Upgrade note:** this replaces the separate daily "Get Started not complete" mail (alert recipients who are not SuperAdmins still get the Get Started part).
- The container image is slimmer: the PowerShell gallery tools and the line editor are removed from it, and test suites, internal notes, unsupported v1 code and documentation screenshots are left out (no Azure CLI or Azure / Graph PowerShell modules, as before)
- The last setup and support scripts no longer need the Azure CLI or any PowerShell module: the deploy report, removing a container stack, the version-drift and credential-expiry checks, enabling self-update, the post-roll smoke and rollback, importing an environment backup, the hybrid worker's Azure side (VM, network, NAT egress, peering, access) and the RFA broker deploy now talk to Azure directly. The only module left is Windows Group Policy on the on-premises hybrid worker. The old version 1 engines and launchers, which needed PowerShell modules, are removed from the product.
- More setup scripts no longer need the Azure CLI: the baseline store's network access and private DNS, the SQL build window, the baseline publish job and its signing key, the source archive publish, the controlled container auto-update and the Manager's MCP sign-in now talk to Azure directly.
- **Access reviews ask the department owners.** The owners of a department now always review their department; people typed under "also review" on a review rule review with them, instead of replacing them. Tick "only these reviewers (not the owners)" to keep the previous behaviour. The review rules page shows who will actually review each department, and flags a department with nobody to review it. **Upgrade note:** a rule that had a reviewer typed in now also asks the department owners.
- **Drift "Apply now" applies only what you ticked.** Before, it re-applied every missing and changed item; now only the ticked items are created or updated. A group imported from the Drift page also takes its role-assignable setting from the live group.
- **Mail recipients whose address differs from their sign-in name now get working Reader access.** PIM looks the address up in the directory (mail, sign-in name or any of the user's addresses) and grants the Reader role under the name people sign in with.
- **Alert and transactional mails use the new mail layout** (logo, environment in the header and footer, the button after the content). A customer-edited template keeps its text.
- **An old workload row without a Resource no longer blocks your commits.** It is shown as a warning with "fix or remove"; only a row your commit adds or changes must have its Resource filled in.
- **The auto-extend policy moved to Settings > Automation.** It is one setting for the whole environment; My people now shows one read-only line ("PIM extends permissions automatically N days before they end") with a link to the setting for SuperAdmins.
- **Delegation overview (All privileged permissions).** The page that lists who holds privileged access right now is
  renamed (it was *Review current delegations*) and gets a **Graph view**, now the default: the live assignments drawn
  exactly like the Access map -- people, the groups they are in, the groups those are nested in, and the roles and scopes
  they reach. Click a box or a line to collapse the board to its path and see its live assignments; tick the ones to take
  away and press **Revoke**. The graph only takes access away (no give / add); revoking is queued under Pending changes
  with the same safeguards as the list (break-glass accounts skipped, a second administrator's approval for large
  batches). **List view** is one click away, every filter applies to both views, and the page remembers your choice.
- **No more "Click Refresh" while it is already loading.** While a read of the tenant is queued or running, the page
  says **Loading current delegations...** with when it started and updates by itself when the read is ready. Refresh is
  disabled meanwhile and never asks for a second read; PIM Manager also ignores a duplicate request.
- **Readable columns in the list.** Scope gets proper room and long Azure paths wrap at "/" (the full path is the
  tooltip); Principal and Role / Group no longer take most of the width; dates and type stay on one line.
- The revoke confirmation now also says that revoking does not change the delegation that granted the access.
## 2.4.574 -- 2026-10-10

- Setup: a customer installation no longer rolls the PIM Manager back on the developer smoke test; the installation verifies it over REST.

## 2.4.573 -- 2026-10-10

- Setup: once sign-in is in front of it, the PIM Manager is made reachable (external ingress) even when an earlier run left it closed.

## 2.4.572 -- 2026-10-10

- Setup: a customer installation no longer runs the developer GUI smoke test after deploying the code; the installation checks the Manager over REST instead.

## 2.4.571 -- 2026-10-10

- Setup: revision restart, registry credential and Log Analytics key reads send the request body Azure expects.

## 2.4.570 -- 2026-10-10

- Setup: storing the PIM Manager sign-in secret works (Azure refused the secret read with HTTP 415).

## 2.4.569 -- 2026-10-10

- Setup: closing the PIM Manager and storing its sign-in secret work again on a new installation (wait for a busy app; no hidden scope error).

## 2.4.568 -- 2026-10-10

- Setup: the non-blocking mail sender step no longer stops on its own wait setting.

## 2.4.567 -- 2026-10-10

- Setup resume from a different internet address: the temporary SQL firewall rule moves to the current address.

## 2.4.566 -- 2026-10-10

- Setup no longer waits for Exchange: if the mail sender cannot be set up yet, it is deferred with a warning and the installation continues.

## 2.4.565 -- 2026-10-10

- Setup: the one sign-in also reaches the helper processes a setup step starts (no hidden extra sign-in).

## 2.4.564 -- 2026-10-10

- Setup resume: the image-pull identity created by an earlier run is found again, so the container apps are created.

## 2.4.563 -- 2026-10-10

- Setup: closing a newly created PIM Manager while Azure still provisions it now waits and retries, and reports the real error if it cannot.

## 2.4.562 -- 2026-10-10

- Setup on a brand-new subscription: the Microsoft.ManagedIdentity (and Microsoft.Insights) resource providers are registered before they are used.

## 2.4.561 -- 2026-10-10

- Managed-tenant install: a failed step now reports its real error in the installation progress.

## 2.4.560 -- 2026-10-10

- Setup works on non-English Windows: protected working folders use security IDs, not English account names ("identity references could not be translated").

## 2.4.559 -- 2026-10-10

- Setup: a browser sign-in now shows as waiting in the installation progress, so a sign-in window is never missed.

## 2.4.558 -- 2026-10-10

- Setup: the one browser sign-in is shared by every script of the installation (no second prompt when the managed-tenant build starts).

## 2.4.557 -- 2026-10-10

- Managed-tenant install: one sign-in for the whole installation -- the build steps reuse it instead of each opening a browser window.

## 2.4.556 -- 2026-10-10

- Setup signs you in once: one browser sign-in now covers Microsoft Graph and Azure (no second sign-in window).

## 2.4.555 -- 2026-10-10

- Browser sign-in: Azure sign-in no longer fails with AADSTS650057, opens a private browser window, refuses another tenant.

## 2.4.554 -- 2026-10-10

- Managed-tenant install without the Azure CLI or PowerShell modules, admin prefix optional, version line in every script; throttling no longer alerts.

- **Microsoft throttling no longer sends failure alerts.** When Microsoft rate-limits a job (or its service is briefly
  unavailable) and the job changed nothing, the run is now shown as **throttled -- retrying** (amber) instead of failed,
  and the job simply retries on its next run. This applies to every job. You are only mailed when PIM cannot work through
  it: the same job has been throttled 12 runs in a row or for 6 hours -- then one mail says the job is stuck. A run that
  applied part of its changes, or that failed for any other reason (a missing permission, bad data), still alerts at once.
- The engine tries a throttled tenant-wide read once more, after a short pause, before it gives up for that run.
- The group activity list behind the stale-access check is refreshed once a day instead of every hour, which takes load
  off Microsoft Graph on large tenants.
- PIM reports in to Invardia every 4 hours instead of once a day, so a stopped installation is noticed the same day.
- The automatic update no longer skips sizing the engine job when Azure is still applying the engine roll a moment earlier: it waits (up to about two minutes) and retries. If the job stays busy, the update log says so in one plain line and the sizing is retried on the next update; the update itself is never marked failed for it.
- The automatic update records the release it applied in a single write, which keeps the protection against re-applying an older release up to date.
- Environments that update from the built-in source (not through Invardia) no longer report that the updater could not move itself to the new version.
- **Quieter logs, lower Log Analytics cost.** The engine's scheduled run (every 5 minutes) prints its start-up details only
  when they change, at the first run of each day, or when you set `PIM_LOG_VERBOSE=1` -- otherwise one line. Messages that
  repeat run after run (for example "the store defines nothing", a workload warning on a group, a skipped job, "waiting for
  another job") are printed the first time, again when they change, and once a day as a reminder. Errors and failures are
  always printed, and every line is still kept in the job's own log in PIM Manager (Jobs > Logs).
- PIM Manager writes a request line to its log only for a failed or slow request (set `PIM_MANAGER_TRACE_REQUESTS=1` to
  log every request). The Azure sign-in (Easy Auth) component logs requests on its own; that part is set by Azure.
- Every setup and support script now starts by printing its own name, version and documentation link (for example "Install-PimManager version 2.4.553 - documentation: https://invardia.com/docs/pim/scripts/Install-PimManager/"), so a saved transcript shows exactly which script and version ran.
- A managed-tenant install no longer asks for the admin account prefix: it is optional. The naming check stays off until the tenant sets its admin account patterns in Settings; replication is not affected.
- The managed-tenant installation no longer needs the Azure CLI: the installer's checks, the managed-tenant build and every step it runs (hosting and image build, SQL admin group, access, mail sender, pull network, enrollment report, support access, end-of-install check, closing the setup firewall rule) now talk to Azure directly, signed in through the Invardia Support app or your own browser sign-in.
- The downloadable setup scripts for the mail sender, the SQL admin group and the workload prerequisites no longer need or mention the Azure CLI. They sign you in through the browser, or use the Invardia support session when one is open in the window, and their help and error messages now describe that. If the setup account cannot grant the mail sender its Exchange rights, a Global Administrator now signs in in the browser for that one step. The SQL admin group script now needs `-TenantId` when you sign in in the browser.
## 2.4.552 -- 2026-10-10

- More setup scripts no longer need the Azure CLI: the deploy identity, the update run, the custom Manager address, the external/internal environment rebuild, SQL network access and the baseline store (storage and private endpoint) now talk to Azure directly. The rebuild keeps secret values out of its restore file, and a Key Vault certificate for a custom address is never saved to a temporary file.

## 2.4.551 -- 2026-10-10

- Guard reports carry the exact UTC times, and a refused telemetry report now names the field Invardia rejected.

## 2.4.550 -- 2026-10-10

- Guard alerts reach Invardia again: the guard report area is sent in the format Invardia accepts (it refused every guard report before).

## 2.4.549 -- 2026-10-10

- Setup and install scripts no longer need the Azure CLI for hosting, containers, deploy, Easy Auth, rolling updates and the update / downlink jobs: they talk to Azure directly (browser sign-in, the Invardia Support app, or a certificate).

## 2.4.548 -- 2026-10-10
- **No PowerShell modules, one way to sign in.** PIM Manager no longer loads or falls back to the Microsoft Graph,
  Az or ExchangeOnline PowerShell modules anywhere it runs for you -- every Graph, Azure and Key Vault call goes over
  REST with the product's own token client (managed identity, certificate, the support session, or a browser
  sign-in). The old module-era library is removed, and a release check fails if a module or a second sign-in path
  comes back.
- **Setup no longer needs the Az PowerShell modules.** The tenant preparation's Key Vault reads, the SQL tier
  change, the managed-tenant key vault step and the database export use REST; the separate Az sign-in helper script is
  gone. (Removing the remaining Azure CLI calls from the install scripts is in progress.)
- **Engine audit events are recorded.** The engine's audit trail holds
  account creation, Temporary Access Pass, approval, licence and access-request events from
  the engine, next to the engine's own change records, joined to
  the job run that made them.
- **Setup signs you in without the Azure CLI.** When you run a setup script yourself, it never uses whoever is
  signed in to the Azure CLI: inside an Invardia support session it uses that session, otherwise it signs you in in the
  browser. **Upgrade note:** complete the browser sign-in when a script asks for it.
- **Hybrid worker: Active Directory without the RSAT module.** Creating the worker's groups and its group managed
  service account now talks to Active Directory directly (LDAP); only creating and linking the worker's Group Policy
  object still uses the Group Policy tools on the domain controller tier.

## 2.4.547 -- 2026-10-10

- Existing installations converge to new install defaults on update (alert recipients, engine start wiring, role checks).

- **Existing installations now get today's install defaults on their next update, not only new ones.** The nightly update
  checks the settings a new installation is given and brings an older installation to the same state, without changing
  anything you chose yourself:
  - **Alert recipients:** an installation whose alert recipient list is empty now gets its SuperAdmins' mailboxes, as a new
    installation does. A list you set is never replaced. When the update cannot look up the mailboxes, it says so in its log
    and points to Settings > Alerting > Recipients.
  - **Start the engine right after a commit:** when PIM Manager already has the right to start the engine job, the update
    switches on the immediate start, as the hosting setup does. A value you set yourself is kept.
  - **Access the installation grants itself:** the update now checks PIM Manager's read access to its own resource group,
    its right to start the engine job, and the engine job's read access to itself. The update may not grant access itself,
    so a missing one is one line in the update log that names the setup script that grants it.
  - **Installations running ahead of their update ring** now get the engine sizing, the database size rule and the checks
    above on every update too. Before, they skipped them because no new version was due.

## 2.4.546 -- 2026-10-10

- Status telemetry also reports the number of Entra groups (adoption dashboard).

## 2.4.545 -- 2026-10-10

- Status telemetry reports the tenant size to Invardia (enabled member users, guests, service principals) so the dashboard can show adoption; counts that cannot be read are left out.

## 2.4.544 -- 2026-10-10

- Automatic job sizing works when the updater may not read the directory: the engine records the tenant counts and the update uses them (no more Graph count failed lines).

## 2.4.543 -- 2026-10-09

- Stale-access check on large, busy tenants: the group-activity list now refreshes every group that answers and keeps the previous value only for groups Microsoft Graph is still throttling, so it converges run by run instead of staying old.
- PIM Activator 1.6.137: the extension now carries the PIM Manager name. The footer reads "PIM Activator – part of PIM Manager" with a **Support** link to the support portal and an **Invardia** link, and **Report bug** copies the cleaned-up error text and opens the support portal instead of a public GitHub issue. The extension id, permissions and update location are unchanged, so installed browsers update in place with no policy change.

## 2.4.542 -- 2026-10-09

- Tenant data refresh: the group-activity list reads every group again (2.4.540-2.4.541 read only the first group of each batch and reported the rest as failed).

## 2.4.541 -- 2026-10-09

- Tenant data refresh: group-activity reads that Microsoft Graph throttled until no answer came back are now treated as throttling too -- the last refresh is kept and no alert mail is sent.

## 2.4.540 -- 2026-10-09

- Tenant data refresh no longer fails (or mails an alert) when Microsoft Graph briefly throttles the optional group-activity list: it keeps the last refresh and reads group activity in batches.

## 2.4.539 -- 2026-10-09

- **Your Pro licence covers every feature of its edition, also the newer ones.** A Pro licence issued before
  the consultant company review, the access request portal, the access request API or the AI assistant endpoint
  existed did not list them, so they showed as "Pro -- not licensed" for a paying customer. The licence now names
  the edition and the product decides what the edition includes: Pro Enterprise and Pro Business unlock every
  single-tenant Pro feature, current and future (Business differs only by its admin-account limit); Pro MSP adds
  the managing / managed tenant features. No new licence is needed when a feature is added. An expired licence
  unlocks nothing. The licence signature check is unchanged.
- **Settings ▸ Licence says why.** Each Pro feature now shows the reason beside it: *included in Pro Enterprise*,
  *included in Pro Business (limits apply)*, *included in Pro MSP*, *needs the MSP licence*, or the licence's own
  reason.
- **A Pro environment is always recognised as Pro by the update and deployment scripts.** When one setup script ran
  another, the inner script could check the stored licence without the certificates that verify it, read a valid Pro
  licence as invalid, and treat the environment as the free edition (or show its Pro features as locked). The licence
  check now always carries its certificates, whichever script runs it.
- **The update ring travels with every status report.** The hourly status telemetry now always names the environment's
  update ring (1, 2 or 3), also where the ring is set only on the update job: it is read from the ring the deployment and
  the last update run recorded in the environment. Invardia's dashboard can then show each environment's update level
  against what its ring approved, instead of "unknown".
- **Setup health to Invardia (Pro, with an install key).** A new switch, Settings > Features & edition > "Send setup health
  to Invardia" (on by default), adds one setup report a day -- and one on every change -- to the status telemetry: the
  state of the critical settings (updater deployed, its nightly schedule, update ring, update pinned on purpose, install
  key, licence, mail sender, alert recipients, engine permissions, last successful engine run, configuration backup) as
  ok, missing, wrong or unknown, every one every time, plus how many engine permissions are expected, missing and extra.
  Only ids, states and counts are sent -- never names of people or groups, tenant data, error text or secrets; an
  anonymous Community install sends nothing of this.
- **Home shows the same control list.** A critical setting that is missing or wrong (for example no alert recipient, or a
  configuration backup that failed) is shown as a health line on Home with what to do -- the same evaluation the setup
  report sends, so Home and Invardia support never disagree.
- **Database space in the daily status report (with an install key).** The daily heartbeat to Invardia now carries how
  much of PIM's SQL database is used and its maximum size (in MB), so Invardia support can warn before the database runs
  full. An anonymous Community install sends neither; when the size cannot be read, both are left out.
- **The end-of-install check reads your licence correctly.** It no longer reports "the licence is Invalid" (and refuses to
  finish the installation) right after the licence step stored and verified a valid licence; a licence that really is not
  valid now shows the reason.
- **An installation that updates through Invardia no longer warns about channel.json.** The updater step says
  "update source: Invardia (ring N)" instead of "channel.json could NOT be read -- this environment will NOT update".
- **A tracked installation shows every deployment step as it happens.** The network, registry, database, image, apps,
  identities, mail, updater, access and alerting steps each report started and their result to the installation tracker
  while they run -- before, only the checks before and the steps after the deployment were reported.
- **The mail sender is shown by the address you chose.** The end-of-install check and Get Started > Mail sender show the
  mailbox's primary address (for example name@yourdomain), with the mailbox's sign-in name (often on the tenant's initial
  domain) as detail. PIM still sends through the sign-in name, as before.
- **The delegation wizard asks for the target of a per-environment workload.** For Business Central, Dataverse, Azure
  DevOps, Power Platform and enterprise-app roles, "Scope within the workload (optional)" is now a required field in the
  workload's own format -- for Business Central "<tenant-id>/<environment>", prefilled with your tenant id -- and the wizard
  refuses an empty or malformed value before anything is staged. The Roles step lists the roles of that environment when
  PIM can read them; when it cannot, you type the name and the page warns that it is not verified. Committing a binding
  row without its target is refused (new check PIM-WL-005; a target in the wrong format is a warning, PIM-WL-006).
- **Removing a workload binding that was never applied no longer fails forever.** When a binding PIM Manager never applied
  (it could not -- for example the row had no target) is removed, the next run completes the removal without calling the
  workload, deletes the row and clears it from Failing now. Deleting such a row in Pending changes deletes it outright. A
  binding PIM did apply still has to be removed in the workload; when the row lacks what that needs, the failure says so
  and what to fill in. On Failing now the button on a workload binding now reads **Stop managing this binding (delete the
  row)**.
- **Status telemetry names the cause of a failed run.** A failed run is reported with the failure code the engine gave it
  (for example "workload-resource-missing" or "permission-denied") instead of "unclassified". Each code is also marked as a
  configuration matter for you or a product defect for us; that mark is sent once Invardia has switched the field on.
  Nothing else in what is sent changes.
- **A re-issued licence reaches your installation by itself.** When Invardia re-issues your licence, the installation
  learns it from the answer to its daily status report and asks for the new licence within 30 minutes -- also while the
  old one is still valid. The new file is installed only after the same checks as always (signature, Pro, your tenant,
  dates), so nothing is trusted on Invardia's word. Needs the automatic licence request, which is on by default (Settings
  ▸ Features), and status telemetry.
- **The active-assignments read no longer runs out of memory on a large tenant.** The scheduled job that refreshes the
  list on Reviews & controls > Revoke now handles Microsoft Graph and Azure Resource Graph results one page at a time.
  It also writes the stored list in one pass, without holding a second copy of every assignment. On a tenant with tens of
  thousands of assignments the job stopped with "System.OutOfMemoryException"; it now completes in a fraction of the
  memory. The stored list and the Revoke screen are unchanged.
- **The engine job is sized for your tenant, at install and on every update.** The installer counts your users, groups
  and service principals (Microsoft Graph `$count`) and sizes the engine job (`ca-pim-tick`) for that count:
  under 5,000 objects it keeps the default (0.5 CPU / 1 GiB); from 5,000 it gets 2 CPU / 4 GiB with a 2-hour time limit;
  from 15,000, 4 CPU / 8 GiB with a 4-hour limit (the largest size Azure Container Apps offers). Every update counts again
  and only ever raises the size. A size you set yourself (`PIM_Bootstrap_Cpu_Tick`, `PIM_Bootstrap_Memory_Tick`,
  `PIM_Bootstrap_ReplicaTimeout_Tick`) wins. If the job ran out of memory or hit its time limit since it was last sized,
  the next update raises it one size and its time limit one step, up to 6 hours. The counts and the size are recorded on
  the job and shown in the System Documentation. The end-of-install check warns when the job is smaller than the tenant
  needs and gives you the command that fixes it.
- **The database is never Basic, and every Standard database has a 250 GB maximum size.** The main database is S0
  (Standard) at minimum, for every edition: a Basic database is raised to S0 at install and on every update, and no other
  tier is changed automatically -- a larger tier is never lowered, and Premium, vCore and elastic-pool databases are not
  touched. To keep a database on a tier you chose, tag it `pim-sql-tier-pin` (for example `S0`); its tier is then never
  changed. Raising a tier does not raise the maximum size, so a database moved up from Basic kept Basic's 2 GB limit and
  stopped accepting writes once full ("has reached its size quota"). New databases are created with a 250 GB maximum, and
  every update raises an existing Standard database below 250 GB to 250 GB (logged before and after), also when its tier
  is pinned. A larger limit is never lowered. The 250 GB maximum is included in the Standard price.
- **New setup script `Set-PimSqlTier.ps1`.** Applies the same database rule on demand -- or sets the Standard tier you
  choose (`-Tier S0`, `S1`, `S2`, ...; never Basic) with the 250 GB maximum size -- and with `-Pin` tags the database so
  updates keep its tier. It prints the database before and after, waits until Azure confirms the change, and `-WhatIf`
  shows the change first. No PowerShell module: you sign in in the browser. Download it from
  https://invardia.com/support/pim/Set-PimSqlTier.ps1.
- **"Out of memory" is now a named failure.** An engine run that ran out of memory is reported as "The engine job ran out
  of memory", with the command that raises the job to the next size. It was reported as unclassified.
- **The System Documentation reads the licence expiry date the same way on every server.** The "licence expires soon"
  finding parsed the date with the server's regional format; it now reads it independent of the language settings.
- **Upgrade note:** the first update to 2.4.539 raises `ca-pim-tick` on a tenant with 5,000 or more users, groups and
  service principals, and raises a Basic database to S0. A larger job size costs a little more while the job runs.

## 2.4.538 -- 2026-10-09

- **Drift: deleting a whole extra group is its own, separate commit.** Delete on an extra group (Reviews & controls >
  Drift, after typing DELETE and the tier-0 warning) now puts ONE red DELETE item into the change queue instead of staging
  a retirement row. It is committed on its own with **Commit this DELETE** on its row in the Change queue; Commit all and
  Commit selected leave it out and say so. Once committed, the engine deletes the group on its next run -- also when
  automatic group retirement is switched off -- within the removal budget, and only a group the drift check listed as an
  extra, that carries your naming prefix, whose name is unique, that is not defined in PIM and that has no break-glass
  account as a member. Who queued it, who committed it and when are in the audit log.
- **The installation gives PIM Manager read access to its own resource group.** The install (single tenant, managing and
  managed tenant) grants the PIM Manager's managed identity Reader on the PIM resource group only, so the System Documentation
  can show the architecture; the end-of-install check verifies it and grants it when missing (a warning with the exact
  command if the installer may not). The security pack and the script documentation list the new permission.
- **A new duplicate group tag is refused.** Committing a group definition whose tag another definition already uses is
  refused: "This tag is already used by <entity>/<row>; pick another tag or edit the existing definition". Duplicates that
  already exist keep working as before (the later definition wins) and show as a warning with how to fix them, so they no
  longer block other commits.
- **Department owners get PIM Manager Reader access by default.** When you add an owner under Access > Departments &
  owners (or in Get Started), a tick "Give PIM Manager Reader access (their normal account)" is on by default: on save the
  owner's normal account is added to Manager access as a Reader, so the links in their approval mail open, and the page
  says who was "added as Reader". Only people who are not yet PIM Manager users are added -- an existing role is never
  changed. Removing an owner does not remove their role; the page lists them so you decide. The Entra and CSV imports
  grant the same way, with a summary of who was added. The default is a setting (More info explains it). Next to the tick,
  "Also create an admin account" (off by default) opens the New admin account wizard pre-filled for that person -- name,
  department, their normal account for PIM's mail, day-2-day tier 1 -- for an owner who will hold a privileged role
  themselves. Approving others never needs an admin account.
- **Admin accounts: filter internal vs external and high-privilege vs day-to-day.** Filter chips above the table --
  Type (internal / external / guest), Privilege (high-priv / day-to-day), Platform (cloud (Entra) / AD (hybrid)),
  Department (including "none") and Status -- combine with each other and with the text filter (several chips in one
  group = any of them; chips in different groups = all of them). Each chip shows how many admins it would leave, "N of M"
  follows every active filter, "Clear filters" resets them, and the browser remembers your chips. Each admin carries a
  High-priv / Day-to-day badge; hover it for the reason. An admin is high-privilege when its name matches the high-priv
  naming pattern, when its level is L0 or its tier T0 (its own level / tier, or an L0 / T0 marker in its name or display
  name), or when its purpose is HighPriv; every other admin is day-to-day.
- **Get Started > Mail sender turns green once mail works.** The step no longer stays "Not done yet" (with a red dot on
  Overview and Get Started) only because the engine job has not sent a mail yet. Until its first send, the engine's line is
  shown as information ("waiting for the engine's first send"), without a fix command; only a send the engine actually
  failed makes it red. Send test mail now proves both sending identities: PIM Manager sends its test at once and the
  engine job sends one more test as its own identity at its next run (started at once when PIM Manager may start it) --
  the page says "Engine test mail queued -- proven in about a minute" and updates the line when the proof arrives. When
  the mail-sender setup script confirmed the scoped send right for both identities and the test mail works, the engine's
  line is green right away. The Overview mail line, the menu badges and the daily Get Started reminder follow the same rule.
- **Custom workloads (for example SAP).** Templates > Custom workloads defines your own workload -- an application PIM has
  no connector for -- with its roles (each with a tier), optional scope levels (such as System and Client) and, if you want,
  its own group name pattern. "Start from SAP example" prefills a starting point to adapt. A custom workload appears in
  Create > Resource delegation beside the connectors (marked CUSTOM); the picker's last entry, "+ Custom (quick)...",
  defines one on the spot from a name and a first role. PIM creates and maintains one Entra permission group per
  delegated role, with its nesting and PIM-for-Groups eligibility and policy, and the application gives access to the
  group's active members (SSO group claim, SCIM or its own role mapping) -- PIM never calls the application. A custom
  workload exports as a template (its definition and the structure of its delegations, no people) and imports into
  another environment, where its delegations are staged in Pending changes. It cannot be deleted while a delegation uses it.
- **The delegation wizard is easier to read.** The wizard dialog uses the available screen (up to 1000 px wide), a picker
  takes the full width of its field and opens in place instead of being cut off by the dialog, and every picker entry
  wraps: the name on the first line, its description in grey below.

- **Get Started > Naming convention shows every naming setting.** Besides the admin word, tenant name, admin account names,
  PIM group name and group tag prefixes (shown first), the step now holds every other naming setting of Settings in
  expandable groups -- Admin accounts (domain, display name suffix, admin type prefixes, environment suffixes, defaults),
  Groups & roles (permission group and administrative unit names, administrative units per group type and level, service
  names) and Hybrid Active Directory (the AD group marker and pattern, account suffixes, OUs, the per-server group) -- each
  with what it renders as. Saving keeps every setting the step does not show.
- **Your organisation names the mail sender mailbox.** Get Started > Mail sender (and Settings > Mail) now sets up a shared
  mailbox in two steps: **Name and create the mailbox** -- the mailbox name, a verified domain of your tenant and the display
  name, with the setup command built from what you type -- and **Validate**, which makes that mailbox the sender, sends a
  test mail and shows every mail check. The setup script takes the same names as parameters (`-MailboxName`, `-MailDomain`,
  `-DisplayName`), and the Exchange scope and role-assignment names now follow your mailbox name (`-ScopeName`,
  `-AssignmentNamePrefix`); an existing installation keeps its existing Exchange names, nothing is created twice. When
  your computer cannot reach the PIM database, the script says so in one line, and `-AllowThisIpTemporarily` can add a
  temporary database firewall rule for your IP that is always removed again. The tenant's licence list is shown only with
  `-Verbose`.
- **"More info" next to every setting.** Every setting on the Settings pages (and in the Get Started steps that set one) has
  a More info button that opens, in place, what the setting does, what changes when it is on and when it is off, the risk
  and how to undo it, what it needs (permissions, edition, other settings), its default and the recommended value -- with a
  link to the full page for that setting on invardia.com. A setting that removes access, silences mail, widens who can do
  something or turns a safeguard off now shows that consequence in the confirmation before the change is made.
- **A security review pack for your CISO.** PIM Manager now comes with a security pack written for the people who approve
  it: architecture, every identity, every permission with why it is needed and what breaks without it, the data it reads,
  stores and sends, vendor access and how to remove it, updates and supply chain, change control, a threat model with the
  controls and the open gaps, a compliance mapping, uninstall, and every script you run with its rights and its state today.
  It is linked from Support, the Licence card and Get Started, and prints to PDF.
- **Every script you run explains itself, previews itself and leaves a log.** Each setup, support and installer script now
  has a documentation page at Invardia (what it does, who may run it, every permission it needs and every change and grant
  it makes, with scope, reason and how to undo it). PIM Manager shows a "What does this script do?" link next to every
  script command it offers, the script's own help (`Get-Help -Full`, `Get-Help -Online`) lists the same permissions and
  links the page, and the script prints the page address as its first line.
- **-WhatIf in every script.** Run any of them with `-WhatIf` first: it signs in, reads, and prints every change it would
  make -- and makes none. A step that depends on an earlier change says it cannot be previewed.
- **Save, verify, read, run.** The commands PIM Manager shows now download the script, check it against the published
  SHA-256 checksum (and show its signature status) before it runs -- never a download piped straight into PowerShell.
  Each script writes a local transcript of what it did and prints where it is.
- **The daily changes mail is redesigned.** It opens with a summary -- how many changes, by how many people, and which need a
  look (removals, tier-0 roles such as Global Administrator, released safety guards, break-glass changes) -- then lists every
  change grouped by kind with before -> after. It carries the PIM Manager logo, a blue button to the right page for the reader
  (SOC analyst: the audit trail for that day; posture: the delegation map; manager: the change history) and a plain link to
  the PIM Manager.
- **Notifications per recipient** (Settings > Mail & alerting > Alerting > Notifications): each recipient's audience, which
  reports and alerts they get, and the lowest alert severity. A recipient who is not a PIM Manager user is added as a
  Reader so the links in their mails open; nobody's existing role is changed.
- **Settings > Reports** shows every report and alert in one place: cadence, recipients, link or attached report, last sent,
  next run.
- **Export PDF** next to Print on every report and list with an export bar: logo, summary, page numbers, date and tenant.
- **A daily reminder while Get Started is not complete**: the open required steps, why each matters and a button to each,
  to the alert recipients; it stops by itself when the required steps are done.
- **System Documentation (Operations > System Documentation).** An architecture and security report of your PIM Manager environment, read live:
  every identity it uses by name and id, each identity's permissions marked expected / missing / extra against what PIM Manager
  declares, the Azure resources and their network exposure, features and security settings, data flows, change history and
  findings with the fix. Export it as a print-ready PDF (cover, contents, page numbers, diagrams) or as JSON. Admin and SuperAdmin
  only; it names identities and permissions, never a secret value; what PIM Manager cannot read is marked not readable.
- **The update ring in the header is calm: just the ring and the version.** The header shows `ring N · <version>` and
  nothing else -- no "failed", "behind", "held" or "pending" flag. The full update picture stays on the Jobs page, worded
  calmly: a check that did not complete says PIM keeps running its version; an environment running a newer version
  than its ring approves is shown as up to date (green).
- **Fix: an environment ahead of its update ring is no longer reported as a failed update.** When an environment runs a
  newer version than its ring approves (rolled ahead on purpose), the nightly update now records "ahead", changes
  nothing -- it still never rolls backward by itself, and nothing is downloaded or built -- and ends successfully.
- **Fix: moving an environment between update rings no longer blocks its updates.** The protection against replayed
  update manifests is now kept per ring, because release sequences are numbered per ring. A value recorded before this
  release whose ring is unknown is never guessed: the update stops with a "needs a look" note naming the one setting to
  change, instead of a failure.
- **Fix: a held environment no longer tries to move to the version pinned at install** when it is managed by an update ring.
- **Drift: an extra now has three clear choices, and Apply now never touches one.** An item that is in the tenant but not
  in PIM (for example a group your own infrastructure code creates with the PIM naming prefix) offers **Import into PIM**
  (stage the PIM row that defines the existing object -- a group is adopted by its exact name, never created a second
  time), **Delete** (remove it from the tenant: a queued removal, or for a whole group its staged retirement, with a
  warning for tier-0 groups and every existing guard and approval) and **Ignore** (hide it, listed and reversible). "Keep"
  is renamed Import into PIM. **Apply now** fixes missing and changed items only: ticked extras are left out of what it
  sends, no question is asked, and the page says to choose Import, Delete or Ignore for them. Nothing was ever deleted by
  Apply now -- it queues a create/update reconcile that removes nothing. Pending changes and the change queue now label
  each entry **IMPORT** (green) or **DELETE** (red), so the two can no longer be confused.
- **A managed tenant's own groups and access are never overwritten by the managing tenant.** When a managed tenant
  already has a group, nesting, role binding or membership with the same key as one the managing tenant replicates
  (for example because both imported the same permission template), the pull now leaves the local row exactly as it is,
  never takes it over and never removes it later, and reports it as "deferred: held locally". This covers every
  group type, including process, project and cross-org groups. The PIM Manager refuses a local group that reuses a
  managing-tenant group's tag or name ("extend it locally instead"), the validator reports the same group defined twice
  as an error, rows a template adds on a managing-tenant group are marked local, and the v1 to v2 import keeps the rows
  the managing tenant sent.
- **Fix: new groups are no longer created role-assignable by default.** Following Microsoft's guidance, a group is created
  role-assignable only when it needs to be: a permission group that holds an Entra ID role (then locked to Yes), or a job
  role / department / organisation / project / cross-org group on Tier 0 or nested into a permission group holding a
  Tier-0 Entra ID role. Every other group -- for example a Tier 1 department group -- defaults to No. The wizards show the
  default with a one-line reason and follow Tier, Type and nesting live until you change the value yourself; a group
  definition that leaves the setting blank follows the same rule when it is created. Existing groups are never changed
  (Entra cannot change this setting on a group that exists).
- **The new direct group wizard is titled for the group you create** -- "New department group", "New organisation group",
  "New project group", "New cross-org group" or "New role group" -- and the title follows the Type of group as you change it.
- **A role-assignable check in validation.** It reports an Entra-role group that is not role-assignable (error), a group
  nested into a Tier-0 role-assignable group without being role-assignable itself (warning, with a one-click fix on its
  definition), role-assignable Tier 1/2 groups that need not be (information), how many role-assignable groups are defined
  against the tenant's limit of 500 (a warning from 80% and over it), and an Entra-role elevation group without
  approval (warning).
- **Operational policy is applied by the engine.** "Require MFA on activation", "Max activation duration" and "Max eligibility
  duration" are applied by the engine on top of every policy template, on the groups and roles PIM Manager manages: MFA is
  added to activation checks that lack it, and a longer activation or eligibility is shortened to the maximum. They never
  loosen a template, and the defaults change none of the shipped templates. The five values on that card that nothing could
  use (default activation duration and the four connection-check values) are removed.
  **Upgrade note:** if one of your own policy templates sets activation checks without MFA, the next engine run adds MFA to
  the policies that use it (through the usual policy-change safety checks). Switch "Require MFA on activation" off first if
  that is not wanted.
- **Demo mode: an unreadable demo group no longer locks out administrators.** If the demo guest group cannot be read,
  nobody is treated as a demo viewer (everyone keeps their own role); Home says so.
- **A blank naming pattern is refused when you save it**, and a blank one already in the store no longer stops the engine:
  the shipped default is used for it, with a warning in every run and on Home.
- **A page switched off in Settings > Features is off everywhere**, also when opened from a link, and the server refuses
  the requests that belong only to that page.
- **"Teams / webhook alerting" now switches the webhook on and off.** It is on by default, so a webhook that posts today keeps
  posting.
- **"MSP downlink / fan-out" now stops the real replication** (the publish on a managing tenant, the pull on a managed tenant)
  when switched off; the run is recorded as held and Home says so. It is on by default, so replication that runs today keeps
  running.
- **Access is never left on past its window:** whatever the state of the request-portal store or the portal switch, nothing
  stops the step that disables an account (and removes an ad-hoc membership) when its window ends.
- **Offboarding after an admin domain change** finds an admin account that was created at an earlier admin domain; PIM
  remembers the domains used before and the account's id once found.
- **Clearing the email redirect takes effect at once** in the running PIM Manager (it used to need a restart).

## 2.4.537 -- 2026-10-09

- **A managed tenant can be installed from Azure Cloud Shell.** The install steps that used Windows PowerShell now run under
  PowerShell 7 when Windows PowerShell is not there (Linux / Cloud Shell); on Windows nothing changes.

## 2.4.536 -- 2026-10-09

- **Install with an enrollment key -- also a single tenant.** An enrollment key from Invardia now installs a single-tenant
  environment too (the environment, its licence and its install key come from the key -- no licence file needed), and the
  guided installer takes the key for a managed tenant of an MSP as well. A retried install after a failure claims again; a
  tenant that is already installed keeps its key.
- **The managing tenant reports its bundle details to Invardia by itself**, so tenants enrolled with a key link to it and are
  let in to its bundle without anyone doing it by hand.
- **The end-of-install check can be run on its own** at any time (it now reads the store with the signed-in account) -- a
  health check of an existing installation.
- **An approved offboard request that nobody queued for the engine** counts as a blocking item in the menu badge for 7 days.

## 2.4.535 -- 2026-10-08

- **The install checks itself before it says "done".** The last install step prints one table -- administrators, the nightly
  updater and its ring, the licence, mail, alert recipients, the engine's permissions and its Reader access at the tenant
  root, sign-in, the setup network window, and for a managed tenant its link to the managing tenant -- repairs what it can,
  and gives the exact command for anything left. Mail and the tenant-root access are warnings, never a failed install.
- **Alert recipients are set by the install** (the address you give, or your SuperAdmins' mail), so alerts reach someone from
  the first engine run.
- **A brand-new Exchange organisation no longer fails the mail setup:** the install waits (up to about an hour) for Exchange
  to accept the send right, with a progress line.
- **Mail is checked piece by piece** in Get Started > Mail sender and on the Overview: the mailbox, each sending identity's
  own proven send, no tenant-wide send right, the recipients (or, for SMTP, the settings, the password in Key Vault and a test
  mail) -- each missing piece with its one-line script. Mail can be skipped for now and never turns the Overview red.
- **Pro Business and Pro Enterprise.** PIM Manager shows your licence dimension in the header, on the Licence page and in
  Get Started. A Pro Business licence covers a set number of managed admin accounts: from 90% it warns, and only a NEW admin
  account beyond the limit is refused. Nothing already running is ever switched off.
- Installs done through the Invardia Support app report each step to Invardia, like the guided install already does.

## 2.4.534 -- 2026-10-08

- **Client onboarding** (was "PIM Activator"): the page now shows both ways to get the PIM Activator to your admins as equal
  routes -- with **Intune** (one command, or by hand: "Download the two files", open next to the command) or on **PCs and
  servers without Intune** (one script, run as administrator on each machine).
- **Blocking items are shown in the menu.** Anything that waits for a person and blocks work -- an approval, a held change
  set, a request a second administrator must approve, a guard holding a plan -- puts a count on its top-menu entry and on
  the submenu entry, and a line on the Overview. It clears itself when decided. Counts that are only informational (the
  pending-changes queue, warnings such as gaps) no longer show in the red "blocking" colour.
- **The commit queue shows only what blocks a commit.** Warnings and informational notes stay on Check for problems.
- **Mail: a shared mailbox or your own SMTP relay.** Get Started > Mail sender and Settings > Mail & alerting offer both. The
  install creates the shared mailbox when it runs as the Invardia Support app; afterwards one published script does it (browser
  sign-in, no certificate). For SMTP the password is kept only in the environment's Key Vault. A test mail proves it.
- **Workload prerequisites are checked by PIM itself** (daily, and on Check again): its own permissions, licences and the
  workload APIs. Entra ID roles and Intune need no onboarding when the engine holds its permissions; only portal-only steps
  ask for a Confirm. The prerequisite script is published at Invardia, signs in in the browser and needs no certificate.
- **Engine Azure access at the tenant root:** the install gives the engine read-only Reader there (Discovery sees every
  management group and subscription). User Access Administrator is an option, for when the engine should assign the Azure
  resource roles you delegate. Get Started > Engine permissions checks both and shows the one-line command when either is
  missing; without Azure delegations a missing Reader is a warning, not an error.
- **Review page:** PIM Manager's own identities, the Invardia Support app and your break-glass accounts are hidden by default,
  each with its own tick to show them.
- **Update ring on a fresh install:** the header shows the ring the install configured ("no update run yet") instead of
  "not recorded".

## 2.4.533 -- 2026-10-08

- **PIM Activator: commands only, and you choose who.** The page no longer creates or uploads anything itself: each step
  shows its status and the ready-to-run command from Invardia (always expanded, one Copy per value). You pick the group per
  channel (PROD / TEST) by name; the command assigns the extension's app and the Intune remediation to that group only.
  Nothing is assigned by default -- and the PIM Activator app requires an assignment, so nobody can sign in until a
  group is assigned. The Intune remediation is one download and one command (it builds its detection and remediation
  scripts itself). The Edge for Business guide is corrected: the install source first (derived from the update URL, not the
  whole site), then the extensions, with the exact setting names. Optional: more tenants for the Activator to choose from.
- **Large commits are fast.** Committing hundreds of rows at once took minutes and could time out in the browser; it now
  takes seconds. A slow commit is never reported as "not saved" when it was saved -- the page asks the server what happened.
- **Get Started:** an Environment name step (step 2). Admin accounts: the legacy manager e-mail is gone (mail goes to the
  department's owners).
- **A new group's PIM policy that is not readable yet** now waits and is retried, instead of failing the run.
- The community edition no longer loads the Pro enrollment library.

## 2.4.532 -- 2026-10-08

- **Discard all pending changes.** A SuperAdmin can now discard every pending (staged, not committed) change at once,
  including colleagues' -- the page says how many and who staged them, asks for a reason, and commits nothing. The same
  entity is no longer listed twice on the Pending changes page.
- **Get Started, reworked.** Naming convention is step 1 (templates create names from it), then licence, engine permissions,
  mail sender, departments, roles & templates, admin accounts (optional), policies (verify and approve, including a held
  first change set), alert recipients, break-glass accounts (with "Skip for now" and a reminder for SuperAdmins), first run
  and PIM Activator (optional). Access mapping and Discovery are no longer part of it. Engine permissions is done when every
  permission is held (it wrongly waited for the mail sender); open steps say they are setup choices, not install failures.
- **Templates leave out roles your tenant does not have**, and say which -- a commit is no longer blocked by them. Two role
  names in the Entra roles reference set are updated to Microsoft's current names.
- **Mail alerting** points to Get Started > Mail sender instead of internal setup text.
- **Self-service managed tenants (MSP):** a managed tenant can be installed with an enrollment key from Invardia, which
  creates its environment and licence and links it to its managing tenant; the managing tenant allows its network by itself.
- Hosting prerequisites also register the Key Vault provider (an empty subscription failed the managing tenant's signing key).

## 2.4.531 -- 2026-10-08

- **Engine permissions without modules.** When the engine lacks a permission, Overview and Get Started now show a download from Invardia plus one command (`Grant-PimEnginePermissions.ps1`) with this environment's values: you sign in in the browser, already-held permissions are left alone, and it also covers the Azure right (User Access Administrator) when that is the missing one.

## 2.4.530 -- 2026-10-08

- **Jobs run side by side.** Jobs that work on different areas (groups, admins, Entra roles, policies, Azure, workloads, reviews) now run at the same time; two runs never work on the same area at once. *Run now* on a busy area is queued and says what it waits for ("queued -- starts when <job> has finished").
- **Every run records its own result when it ends**, and a run cut short by an update or a platform restart is shown as *interrupted -- runs again* (grey), not as a failure; only twice in a row turns it red.
- **Jobs page:** grouped into Engine / Maintenance / Reports / Updates, what needs attention first, one line per job with a details panel.
- A role assignment refused because the group is not role-assignable now names that cause and its fix.

## 2.4.529 -- 2026-10-08

- **Get Started is a real wizard.** Every step now has its own fields right in the step (licence, departments and owners, roles and templates, admin accounts, access mapping, policies, alert recipients, break-glass accounts, first run, PIM Activator, discovery) and saves through the same place as the normal page. Previous / Save & exit / Save & next; a refused save stays on the step with the reason under the field; people are found by name.
- **No double removals.** Asking to remove something that is already waiting in the queue adds nothing and says "already queued".
- **Demo mode** (off by default): visitors in a demo group can look at everything and stage changes, but nothing is saved; a banner says it is a live demo.
- The setup scripts now call the support identity the **Invardia Support app** (`-SupportAppId`; the old parameter name still works).
- **Large tenants:** the current-assignments snapshot is saved with a longer time limit, so a busy database no longer drops a snapshot of ten thousand assignments.

## 2.4.528 -- 2026-10-08

- **Operations › PIM Activator, rebuilt as a guided page.** Five steps like Get Started (the Entra apps, the settings, the Intune remediation, Edge for Business, servers), each showing whether it is done, and the page now scrolls.
- **Create buttons.** *Create / Repair* for the PROD and TEST apps and *Upload to Intune* (plus *Check Intune*) work right from the page: you sign in with your own Microsoft admin account in a small window, and only the permissions that button needs are asked for. The PIM Manager itself gets no new rights in your tenant.
- **Edge for Business guide.** Microsoft offers no API for Edge for Business, so this step is a guide: one card per extension with exactly the fields the Microsoft 365 admin center asks for, and the two settings to paste (ExtensionSettings and ExtensionInstallForcelist, both extensions in one policy).
- **Scripts without modules.** Every PIM Activator script (app registration, Intune upload, servers) needs no PowerShell module: plain REST and a browser sign-in. Each step shows where to download it and the exact command.
- **External companies: an Edit button.** A company reads as text until you click Edit; a new company opens ready to fill in.
- **Drift: Delete says it worked.** After Delete the row reads "queued for removal", and the same item is not queued twice.
- **Mail sender fix.** Setting up the mail sender now stores the address Microsoft Graph knows the mailbox by, so mail no longer fails when the mailbox's sign-in name and mail address differ.
- "Delegations — edit in a table" is now **"Delegations — all rows"**.

## 2.4.527 -- 2026-10-07

- **PIM Activator page: one app for both channels.** When a single PIM Activator app serves both PROD and TEST, the page now shows that TEST uses it (and fills in its id) instead of reporting the TEST app as missing.

## 2.4.526 -- 2026-10-07

- **Operations › PIM Activator.** One page to deploy the browser extension admins activate with:
  - **the Entra apps**, PROD and TEST: whether each exists with the right redirect addresses, and the command that creates or repairs it;
  - **the settings catalog**, filled in from this environment (name, app, default justification and duration, optional group prefix and limits);
  - **the Intune remediation**: Build gives you both scripts with the settings filled in, ready to download, plus the upload command, targeted at a group, all devices or all users;
  - **Edge for Business**: the ready JSON for everyone (PROD) and for test users (PROD + TEST);
  - **servers and devices without Intune**: the exact install command.
- The remediation upload script can now target all devices or all users, not only a group, and no longer needs any PowerShell module: you sign in in the browser and it asks only for the Intune permission it uses.

## 2.4.525 -- 2026-10-07

- **Get Started.** A new menu item guides a new environment through the steps that make it work: licence, engine permissions, mail sender, departments and owners, roles, admin accounts, access mapping, policies, alert recipients, break-glass accounts and a first run, plus the optional PIM Activator and discovery. Each step is marked done or still open from your own data, with a progress bar, and opens the page that does the work. The menu shows a red **!** while a required step is still open.
- **The drift report is biweekly by default.** "Configuration drift detected" now goes out every two weeks unless you choose otherwise, and the choice is also in Settings (under Alerting). The Drift page itself is always current.
- **Clearer errors.** A role at an administrative unit whose group, unit or role cannot be found is now explained (with the fix) instead of "unrecognised failure".
- **Licence alerts reach Invardia.** The MSP licence check now reports in a form Invardia accepts.

## 2.4.524 -- 2026-10-07

- **Every mail names its environment.** The subject starts with the environment's name (for example "[Production] ..."), and every mail ends with a footer naming the environment, the tenant and its id, the PIM Manager version and the link to that environment -- never just "this tenant".
- **Shorter menus.** "Audit & Settings" is three menus: **Templates** (mail, policy and workload templates, tenant baseline), **Operations** (audit trail, commit history and undo, backups and restore, guards, support) and **Settings** (settings, Manager access and roles, emergency access).

## 2.4.523 -- 2026-10-07

- **Jobs: "ok" means ok.** A job that ran shows a green **ok**, also when it had nothing to change (it used to say "no-op" in yellow, which read like a warning). The result column is wider, shows two lines and expands with **more**.
- **The guards panel clears itself.** It shows only guards that tripped in the last two hours; older ones fold into "earlier -- no longer tripping". Nothing to acknowledge.
- **Daily reconcile, in plain words.** The card says what it does, that it is running, what the last run did, and that access PIM did not create is left alone (with a link to Review current delegations to clean it up). Pause is folded away as an option.
- **Mail setup runs as the signed-in account.** The step that creates the notification mailbox and scopes its send right to that one mailbox can now run as the signed-in account or Invardia support, without a certificate.

## 2.4.522 -- 2026-10-07

- **Review current delegations shows what PIM Manager does NOT manage.** The page is for cleaning up access PIM Manager does not manage, so assignments it does manage are hidden by default. Tick **show managed by PIM Manager** to see them, each marked **MANAGED**. An assignment counts as managed when the engine matched it to your configuration in its last drift check (which also runs right after every update).
- **Deleted admin accounts no longer look active.** On Admin accounts, deleted accounts are hidden with the removed ones (**Show removed and deleted**). A deleted account shows no actions, only that it was deleted and that Entra keeps it restorable for 30 days.
- **Setup steps as single-file downloads.** PIM's setup scripts can be built as standalone files that Invardia publishes for download, starting with the step that gives Invardia support access to the PIM database.

## 2.4.521 -- 2026-10-07

- **Remove an entry from the change queue with one click.** Every pending or failed entry in the change queue has its own **Remove from queue** button (a reason is asked for and recorded). The entry is never applied and stays in the history.
- **No false alarm for items the engine never touches.** The drift check no longer raises the "over the removal budget" warning on the Guards panel: nothing is removed from what it lists until you choose so on the Drift page. The items are still listed there.
- **Fresh data right after every update.** After a successful update the engine refreshes the tenant cache and then the drift check at its next run, instead of hours later.
- **The record list is no longer cut off.** The list of record types next to the table fits the window, so the last entries can be reached.

## 2.4.520 -- 2026-10-07

- **Group owners follow Microsoft's guidance: no standing owners.** The standard PIM for Groups policy requires an active owner assignment to end, after at most 180 days (Entra's own default). Owners that PIM Manager itself keeps on its groups are not affected: they are kept as group owners by the engine, not through owner assignments that expire.
- **Times are shown in your local time.** Update times in the PIM Manager were shown in UTC, without saying so. They are now shown in your browser's local time.

**Upgrade note:** an unchanged standard group template is upgraded automatically. If you changed yours, the Manager reports that a newer standard is available, and nothing changes until you take it over.

## 2.4.519 -- 2026-10-07

Installation through Invardia support, rehearsed end to end on fresh test tenants (single tenant, Community, and a managing + managed tenant pair).

- **A new Pro or trial installation updates itself from day one.** The installation sets up the nightly update job with Invardia as its source, on update ring 3 by default (ring 2 for design partners). Before, a Pro installation made by the guided install got no update job at all.
- **The install key is in place within minutes.** The installation stores the install key Invardia issued with it. When none was issued, the installation queues the claim, so the engine claims the key at its next run (within five minutes) instead of up to six hours later.
- **Invardia support can run the installation.** The setup scripts accept the Invardia Support app's own session, for its own tenant and subscriptions only. The rights check reads the app's own permissions, so it no longer warns falsely. An installation run by the Support app must name at least one person as the PIM Manager administrator: the app itself never becomes one.
- **The managing and managed tenant build does the whole job.** It now also registers the licence, gives Invardia support its access, and sets up Pro updates from Invardia. It refuses a licence that cannot run the managing / managed tenant setup before storing it: a managed tenant runs the managing company's MSP licence.
- **A new managed tenant's pull no longer fails while nothing is published for it yet.** It reports "nothing to apply" instead of failing and backing off.
- **The post-install health check runs on a brand-new installation.** It installs the Azure CLI log extension it needs, and reads the live console log when the log workspace has nothing yet.
- **Hand-run rolls respect Invardia's rings.** After installation, an environment on ring 2 or 3 that updates through Invardia is updated only by its own update job; a host-side roll is refused and names the job to start.

- **Invardia's details everywhere.** Questions and licences go to info@invardia.com, support to portal.invardia.com or support@invardia.com, and the trial, order and pricing pages are linked from the README. The PIM Manager and the licence messages say "PIM Manager Pro" and point to Invardia.
- **Corrected wording.** The Community edition is "updated with one command from the public release" (it has no in-cloud updater), and the README now says that the licence request and status telemetry are on by default and can be switched off.

**Upgrade note:** none. Existing installations keep their update source and ring.

## 2.4.518 -- 2026-10-06

- **Admin accounts: one clear band per admin.** A thick divider and alternating shade between admins, more room, the whole row highlighted under the mouse, the selected row marked, and the admin's name written above that admin's own action buttons -- so a button is never pressed for the wrong person.

## 2.4.517 -- 2026-10-06

- **The daily reconcile now removes by default.** Items PIM granted and you later removed in PIM are removed from the tenant by the daily reconcile, when all five safety rules hold. Set the reconcile removal mode to `report` to keep report-only. Admin accounts are never removed by the reconcile, and items from before the change journal are never removed.
- Test fix: a source scan no longer stops on Windows PowerShell 5.1 when test output paths exceed 260 characters.

## 2.4.516 -- 2026-10-06

Same code as 2.4.515, rebuilt. The 2.4.515 build package was made from an earlier commit by mistake; 2.4.516 is built from the released code. Use 2.4.516, not 2.4.515.

## v2.4.515 — Undo, backup and restore, a pausable daily reconcile, releasing guards, and Remove from PIM

- **New: Commit history & undo** (Audit & Settings). Every commit from the change journal -- who, when, who approved it,
  what it changed. A SuperAdmin can undo any commit, an Admin only their own. You tick the rows to reverse; the undo is
  staged in Pending changes and committed with the normal approvals, recorded as an undo of that commit, and can itself
  be undone. A row someone changed again later is shown as "changed since" and left unticked.
- **New: Backups & restore** (Audit & Settings). A daily configuration backup and "Back up now": departments, companies,
  admins, groups, delegations, workload bindings, templates, settings, the break-glass list, the job schedule, rings and
  the MSP registry. Secrets are never stored. Backups are kept 90 days by default (a SuperAdmin setting), pinned ones
  longer. A SuperAdmin restores what they pick from a backup: the page shows what was added, removed or changed since, and
  the ticked rows are committed as a normal, undoable restore.
- **New: pause the daily reconcile** (SuperAdmin, with a reason and an optional end time); a banner shows it on Home and
  Jobs. Commits, deltas and Run now keep applying. The daily reconcile now also **reports** which leftovers PIM itself put
  in place it would remove, and which rule held each one -- it removes nothing yet, never touches admins, and never
  touches anything that existed before the change journal.
- **New: Guards** (Audit & Settings). Every protective guard shows whether it is holding something and exactly what. A
  SuperAdmin can release that exact plan, with a reason, for one run or until a time (at most 24 hours); a changed plan
  is held again. The removal budget can now be raised for one run (to at most 50). Some guards can never be released.
- **New: Remove from PIM** on Admin accounts: every delegation is removed and the account is disabled but kept. And an
  API for operators: `DELETE /api/admin-accounts/<upn>` and `POST /api/admin-accounts/remove-from-pim`.
- **Changed: who may delete an admin account.** A delete by an operator is its own approval -- it is never parked for a
  second person. A SuperAdmin or an Admin may delete any admin; a delegated operator only admins at or below its own
  level and tier (a level-2 helpdesk can never delete a level-1 or level-0 admin).
- **Changed: with "Allow an administrator to approve their own requests" on**, a disable or offboarding commits directly
  and is recorded as self-approved, instead of waiting for an approval request.
- **Engine:** each commit's result in the tenant is recorded per item (created, updated, removed, already present,
  failed), credited to the commit that asked for it.

## v2.4.514 — A central admin is never deleted in a managed tenant; Pro updates follow the environment's own ring

- **Account deletion stays with each managed tenant.** The managed tenants copy a central
  admin's status as it is, and a managed tenant only
  **disables** a central admin marked as deleted; deleting an account stays each tenant's own decision.
- **Changed: Pro updates follow the ring PIM sets in the environment.** The update request carries the environment's own ring, and
  an update published for another ring is refused. An environment with no ring set does not ask for Pro updates.

## v2.4.513 — Delete an admin account, a clear administrator import, and a clearer bulk page

- **New: Delete account** on Admin accounts (each row and the selection bar), for a SuperAdmin. You type DELETE to confirm;
  the account is staged as deleted with all its delegations removed, held for the offboard approval like a disable, and
  then deleted in Entra ID by the engine. Break-glass accounts are never deleted, at most five accounts are deleted per
  run, and Entra keeps a deleted user restorable for 30 days. PIM itself still never deletes an account because it is
  missing from the definitions.
- **New: Admin accounts › Import administrators** (SuperAdmin only), moved from Create & change access. The page shows the
  exact format -- a header line, one administrator per line, every column with what it means and an example -- and offers
  a template to download. **The UPN is the key**: choose **Skip existing** or **Overwrite existing (replace)**. Every line
  is previewed as new, overwrite, skip or invalid (a duplicate UPN, a user name that belongs to someone else, a value that
  is not a UPN) before anything is staged.
- **Improved: Duplicate an existing group** offers only group types (no longer "Administrator accounts"), lists the groups
  by name, and refuses a new name whose tag already exists -- shown while you type.
- **Improved: Move an admin between groups** loads the admins first and says "loading" instead of "no admins found",
  lists them by name, and refuses a destination that does not exist or that the admin is already in.
- **Changed: the account auto-disable controls** in the Admin accounts selection bar are one labelled group, "Account
  auto-disable date": push it out by N months / days, or set it. They change the account's date -- the day it is disabled
  -- not the expiry of its delegations.

## v2.4.512 — An Admin accounts menu

- **Changed: a new Admin accounts menu, left of Access.** It holds **Admin accounts & TAP** and **Invite a guest or
  consultant**, which moved there from Access.

## v2.4.511 — Every configuration change is journaled; admin accounts in the delegations table

- **New: a change journal.** Every change to PIM's configuration is now recorded with the full record before and after,
  who made it, who approved it, where it came from (a commit in the Manager, a restore, a sync, a background job) and its
  commit. The record is written in the same database transaction as the change, so a change can never exist without it;
  the journal can only be added to, never changed. It is the base for the coming per-commit undo and for removals that
  touch only what PIM itself put in place. Each commit now carries one id across the audit trail and the commit watcher.
- **New: admin accounts in "Delegations — edit in a table".** The admin accounts are listed first. Each admin row has
  **Remove all delegations** (the account stays as it is) and **Disable & remove delegations**; both are staged in
  Pending changes like on the Admin accounts page.
- **Fixed: External Companies showed no departments to choose as sponsor** the first time the page opened. It now waits
  for the department list, and says so when no department is defined yet.

## v2.4.510 — Rolling back from a backup is SuperAdmin only, and the Job schedule shows local time

- **Changed: restoring a table from a backup ("Backups / Undo") needs the SuperAdmin role**. A restore
  replaces the whole table, so it is kept for the SuperAdmin role.
  The audit trail now lists what the restore changed, row by row, and names the person who restored; the engine starts
  right away to apply it. Other roles see "SuperAdmin restores" instead of the button. A per-commit undo that goes through
  the normal approvals is planned to replace it.
- **Fixed: the Job schedule showed the next pull / next publish time in UTC.** It is now in your browser's time zone, like
  every other time in the PIM Manager.
- **Fixed: Discovery had no regular menu entry.** "Discovery: create what is new" under Access is now a normal menu item
  (it still opens on the new items).
- Internal: test fixes after the full test run (no change to how PIM behaves).

## v2.4.509 — PIM only ever removes what PIM manages

- **Fixed: a full reconcile with removal (prune) could remove access that was granted outside PIM Manager.** It removed
  every live item no row described. What the engine reads is wider than what you define: every member of a PIM group,
  every role a PIM group holds, every grant on an app a row names. The engine now keeps a record of the items it manages
  (matched to a row or created from one), and a prune removes only those. Everything else is reported as unmanaged and
  left alone. If that record cannot be read, nothing is pruned. Scheduled runs never prune, so no environment lost access
  this way.
- **Fixed: direct Entra role rows only look at the roles they name.** A role someone assigned by hand to the same user is
  no longer read, so it can never be a removal.
- **Fixed: app-role assignments.** A desired assignment now matches its live grant, so it is no longer planned as new on
  every run. A deleted app-role row (a removal) is applied.
- **Defender XDR and Intune removals.** A deleted row (a removal) is applied. An
  assignment that also holds another principal is never deleted, because the delete would take that principal's access
  too: the run reports it instead.
- **Changed: offboarding removes the admin only from groups PIM manages.** Memberships in other groups are reported,
  not removed.
- **Fixed: group retirement refuses a group name that more than one live group carries.**

## v2.4.508 — Remove a group's delegations, with or without deleting the group

- **New: two clean-up actions on a group, per row and for a selection.**
  - **Remove all delegations, keep the group** (the broom): every assignment, nesting and Entra / Azure / workload role
    binding naming the group is removed by the next engine run.
  - **Remove all delegations, delete the group** (the bin, now red and easy to see): the same, and the group is deleted in
    Entra ID. It no longer refuses because delegations or live assignments still exist -- it removes them.
  - Both are staged in Pending changes.

## v2.4.507 — Group tables show the group first

- **Changed: on the group tables (e.g. Departments) the group comes first** -- its name, description and tag -- and the
  sponsoring Department after the tag.

## v2.4.506 — "A new version is available"

- **Changed: after an update the Manager tells you a new version is available**, naming the new and the old version, in
  a calm bar with a Reload button, instead of "Session expired". Your staged changes are kept and put back after the
  reload, and the page never reloads by itself. The same behaviour is coming to Invardia and SecurityInsight.

## v2.4.505 — Times in your own time zone

- **Changed: every time the Manager shows is in your browser's local time zone** (daylight saving included), never UTC.
  That covers the audit trail, jobs, approvals, access requests, drift, the Overview tiles and every other page.
  - Prints made as evidence name the time zone.
  - A date you pick (e.g. the audit trail's From / To) is your local day.
  - Stored times, logs, exports and the API stay in UTC.

## v2.4.504 — An External Companies page, clearer portal wording

- **New: the External Companies (Consultants) page**, laid out like Departments & owners.
  - One row per external company: its 1-2 contacts (a consultancy manager, a support / helpdesk address), the sponsor
    department, how often it is reviewed, notes, and the consultants linked to it.
  - The contacts get the access-review mail, sign in with a magic link and confirm or deny each consultant. A consultant
    they no longer work with is offboarded.
  - The menu entry opens this page; it used to jump into Access requests.
- **Changed: the request portal's sign-in field** reads "Admin Account (UPN) or e-mail address (external/consultant)".

## v2.4.503 — Records grouped as direct and indirect groups, quick clean-up

- **Changed: the records list is grouped as Direct groups, Indirect groups, Who gets what and Other records**, and the
  delegations view now lists departments, organisation units, projects and cross-organisation groups too. The note at
  the top is gone.
- **New: quick clean-up on a group row.** One button takes a group out of PIM together with every delegation that names
  it -- members, nestings and Entra, Azure and workload role bindings -- staged in Pending changes. The next engine run
  removes the access.

## v2.4.502 — Enable / disable admins, a clearer request portal

- **New: Enable and Disable on the Admin accounts page**, on each row and for a selection. **Disable & remove
  delegations** keeps the account (disabled) and takes all its access away on the next engine run. Everything is
  staged in Pending changes; a disable needs the offboard approval unless self-approval is on.
- **Changed: the Stop managing dialog** says "Stop managing" instead of "Delete".
- **Changed: the Request for Authorization (RFA) portal.**
  - It finds an admin or consultant by their admin account (UPN), their contact e-mail or their mail-forward (home)
    address. The PIN goes to the address they read, and an admin with only a forward address can now use the portal.
  - The sign-in page asks one plain question.
  - The header reads "Request for Authorization (RFA)" with the PIM Manager logo and, when set, your organisation's
    name. A support e-mail, when set, shows a "Need help?" line.
- **New: Settings > Access requests (RFA): company name and support e-mail** for the portal.

## v2.4.501 — Removals go live on the next run, permission templates in one place

- **Fixed: a removed delegation is taken away on the next engine run.** Deleting an assignment (Stop managing, a row
  delete) removes the membership in Entra:
  the removal is applied by
  the next delta run, minutes after the commit, and the row disappears once the removal is confirmed. Access that
  no row describes shows as an extra on the Drift page.
- **Changed: the permission templates moved from Create access to Audit & Settings > Workload templates**, next to the
  template packs. **Import...** opens them there.

## v2.4.500 — Clearer menus, an easier admin wizard, stale approvals fixed

- **Fixed: expired approval requests no longer count as waiting.** A request past its 72-hour expiry was still counted
  on the Approvals badge and the Overview.
- **Changed: the admin wizard asks the important things first.**
  - Step 1 starts with the **admin type**: Internal admin, Consultant (a local account in this tenant), or Consultant (a
    B2B guest who keeps their own identity).
  - **Company** is shown only for a consultant, as a dropdown of your external companies.
  - Two consultant templates (local account and B2B guest) set the type for you.
  - **Create on** and **TAP valid from** are dropdowns of common choices (now, next week, next month, a date), with a
    custom expression still possible.
- **Changed: the menus.**
  - **Departments & owners** moved to Reviews & controls, next to **External Companies (Consultants)** (renamed).
  - **Workload templates** has its own page under Audit & Settings, next to Policy templates and **Tenant Baseline**
    (formerly Tenant conformance).
  - **Discovery** is one menu entry.
- **Changed: the Access requests page** is laid out in cards and picks the admin for an IT override from a list.

## v2.4.499 — Tamper-proof audit trail, retention, request portal + consultants in the menu, more safety alerts

- **Changed: the audit trail is tamper-proof, also directly in the database.** The database itself refuses any
  change to an audit row. A row can only leave through the audit retention job, and only once it is older than the
  retention period.
- **The audit trail names the person behind every change.**
  - A change the engine makes because someone committed it is now recorded with that person as the actor.
  - When a second administrator committed it, or an approval authorised it, the approver is recorded too.
  - The commit and every change it led to share one correlation id, so you can follow a request from the commit to each
    change in Entra ID or Azure. Removals are attributed as well.
  - Changes nobody asked for (a scheduled reconcile, an expiry) still say "engine".
- **New: audit retention.** The Audit page shows how long the trail keeps its rows. By default it keeps every row, as
  before. A SuperAdmin can set a retention period of 13 months or more. A daily job then removes older rows and
  records each run in the audit trail itself.
- **New: delegated administrators see their part of the audit trail.** A delegated administrator can now open the Audit
  page. It shows their own actions and the events about the departments, groups and admins they own. The full export
  and the evidence print stay with administrators.
- **Changed: more numbers follow your number format**: durations, the audit counts, the search and table counters.
- **New: the request portal and the consultants are easy to find.** The menu now says **Access requests (RFA portal)**
  and has its own **Consultants & companies** entry. The page shows the portal link to hand out (with a Copy button) and
  a **Manage companies** button.
- **Changed: requesting the licence from Invardia and Pro updates from Invardia are ON by default.** Both can still be
  switched off under Settings > Features.
- **New: three more safety alerts.**
  - A scope whose definitions disappeared while live items remain: alerted once.
  - A managing or managed tenant whose Pro licence no longer covers MSP: alerted hourly (critical when refused, a
    warning in the grace period).
  - A drift check that finds more extras than the removal budget allows: an early warning, before the next apply holds
    them.

## v2.4.498 — Menus open on hover, numbers in your format, audit evidence print

- **New: the menus work as a menu bar on a desktop.** Pointing at a menu opens it, moving to the next menu switches at
  once, and the menu stays open long enough to move into it. Arrow keys move between menus. Phones and touch screens
  still open a menu with a tap.
- **New: numbers in your regional format.** Choose how numbers are shown (Automatic, Danish, English US, English UK
  or German) in the status line. The choice is remembered in your browser. It applies to the numbers on the Home page
  first. Dates stay in the ISO format (yyyy-MM-dd), and exports stay in machine format.
- **New: print the audit trail as evidence.** The Audit page has a **Print as evidence** button. It prints the whole
  filtered trail, headed by who printed it, when, the filter and the time range.
- **Changed: exporting or printing the audit trail is itself recorded in the audit trail**, with the filter used and the
  number of rows.

## v2.4.497 — Stricter update checks, release publishing to Invardia, one accessibility fix

- **Changed: a Pro update must state its archive size.** An update whose signed description has no archive size is
  refused, and every download is checked against both its signed size and its signature-protected hash.
- **New (for the maintainer): publish a release to Invardia's Pro update platform.** `tools/setup/Publish-PimInvardiaRelease.ps1`
  builds the release package from the release tag, checks it, and with `-Apply` uploads it with the publisher's
  certificate. Without `-Apply` it only shows what it would send.
- **Fixed: the auto-extend lead-days field has an accessible name**, so screen readers announce what it is.

## v2.4.496 — Every safety guard is seen; telemetry on by default

- **New: when a safety guard steps in, you hear about it.** Whenever PIM holds or refuses something to protect your data
  (for example the per-run deletion ceiling, the account-disable breaker, a policy mass-change hold, or a commit that would
  remove many rows), it:
  - mails the alert recipients on the first trip, and then at most once a day per guard with how often it tripped since;
  - lists it under **Jobs** in a new *Guards that protected your data* section, with the measured values, the limit and
    what to do;
  - records it in the audit trail; and
  - reports it to Invardia with the status telemetry, so a Pro customer's support team can follow up.
  Nothing is lost when a guard trips: it is the safe outcome. The guard mails can be switched off with the setting
  `GuardAlertMail`.
- **Changed: status telemetry to Invardia is on by default.** It stays switchable under Settings > Features; switching it
  off is reported once and then nothing more is sent. Without an install key it is anonymous.
- **Fixed: a failed AD group creation now says what to fix.** When the hybrid worker cannot see or write the OU for new
  AD groups, the message names the missing right and the group to grant it to, instead of "The server is unwilling to
  process the request". The worker setup now also grants read access on that OU.

## v2.4.495 — Hybrid AD at scale: critical groups first, changes at once; job cadence counts from the finish

- **Changed: the hybrid worker keeps critical AD groups fast, however many servers there are.** It now runs three
  continuous processes that never wait on each other:
  - **Critical group sync:** every AD-mirrored group except the per-server groups (for example Domain Admins). A pass
    runs every few seconds, so emergency access reaches Active Directory within about 20–30 seconds.
  - **Server group sync:** the per-server local-administrator groups, read in parallel batches (50 groups per batch,
    8 batches at once by default; both adjustable under Settings > Hybrid AD & workloads).
  - **Change detection:** a new or changed AD admin account or AD group definition is created or updated in AD within
    seconds of the commit. The timed runs remain as a safety net.
  - While the server sync is not running, the critical sync covers every group, so nothing is ever left out.
  - The processes no longer restart on a timer; they restart only for a new version or when the watchdog finds one hung.
  - **Upgrade note:** the worker's nightly update now also brings the task layout of the new version. A worker installed
    before this version gets the new tasks once by running `Install-PimHybridWorker.ps1 -Phase Layout` (or `-Phase
    Configure` again).
- **Fixed: a job's cadence now counts from when the job finished.** A job that takes 8 minutes on a 5-minute cadence
  is next due 5 minutes after it finished, never while it is still running. The Jobs page says so: "5 min after it
  finishes", with the finish time in the next-run tooltip.

## v2.4.494 — Central (uplink) access is shown apart and is read-only on a managed tenant

- **New: on a managed tenant, everything the managing tenant sent is marked and read-only.**
  - **Access map:** boxes from the managing tenant carry a **CENTRAL** badge and their links are drawn in teal. Selecting
    one says it is read-only here; removing a central link from the map is refused with the reason.
  - **Review current delegations:** a central admin's assignments carry a chip. A standing central assignment cannot be
    selected for revoke. An activation of an eligible central assignment can still be ended, because that is this
    tenant's own decision.
  - A central admin can still be given **local** access (one of this tenant's own groups); those links are local and
    fully editable.
  - The Manager also refuses, when you commit, any change that would alter or remove a row the managing tenant sent, or
    make a new row look as if it came from there. The refusal is recorded in the audit trail.
- **Fixed: the Environment name examples are generic** (`Test (EU)`, `Production`).
- **Changed: every Active Directory placement is in one place.** The admin-account OUs (Day2Day / High Priv) moved from
  Settings > Naming & accounts to Settings > Hybrid AD & workloads, right below the Hybrid Active Directory card that
  holds the OU for new AD groups.

## v2.4.493 — Mail check wording, the environment name card, and a shared update verifier

- **Fixed: the permission banner now says how to prove mail works.** When mail sending has not been proven yet, the
  banner points at **Settings > Mail & alerting > Send test alert** (which needs at least one alert recipient).
  *Verify permissions* only re-reads permissions and sends no mail, so pressing it could never clear the warning.
- **Fixed: the Environment name card is easy to find.** It is now the first card under Settings > *Naming & accounts*;
  in 2.4.492 it landed in the last tab, *Other*.
- **Fixed: an engine run over an empty set of definitions clears old per-item failures**, so the Overview no longer
  shows failures from an earlier run after everything was removed.
- **Changed: the update-manifest verifier is its own product-neutral file**, so every product that takes signed updates
  from Invardia runs the identical check. Behaviour is unchanged.

## v2.4.492 — The environment's name in the header, and a restore from backup

- **New: give each PIM environment a name, shown at the top of every page.** Set it under Settings > *Environment name*,
  for example `Production` or `Test (EU)`.
  - It appears as **Environment**, left of Mode, and in the browser tab (`PIM Manager (<name>)`), so several open PIM
    Managers are easy to tell apart.
  - It works the same for a single tenant and for managing and managed tenants.
  - The tenant name and Tenant ID are still shown on the right. The Tenant ID now has its own caption.
  - Only a SuperAdmin can change the name, and the change is audited.
  - The name is never copied to another environment.
- **New: bring an environment's configuration back from its backup.** `tools/setup/Import-PimEnvironmentBackup.ps1` copies
  a restored backup into another running environment, for example after a rebuild:
  - **What it copies:** the definitions, the settings, the audit trail and the undo snapshots.
  - **Plan first:** without `-Apply` it only shows the plan.
  - **Before it writes:** with `-Apply` it saves the target's current settings to a file, then pauses the engine, then
    writes everything in one transaction. The engine stays paused until you have reviewed the result.
  - **Never overwritten:** a definition the target already has is left alone. The target's own identity settings
    (licence, mail sender, URLs, scheduler state) are never copied. People lists are merged, so nobody loses access.
  - **Audit trail:** the old trail is appended unchanged, and the import itself is recorded.
- **Fixed: no "Core functionality is BLOCKED" warning about Azure when you use no Azure delegations.** Azure
  role-management rights are needed only when you define Azure resource delegations. Without any, their absence no longer
  shows as blocked. With some defined, a missing right is still reported as an error.

## v2.4.491 — A safer database administrator group, a hybrid worker without a public IP, Pro updates and status telemetry

- **Changed: the database administrator is always a role-assignable group.** The group that administers the PIM
  database must be role-assignable, so that only privileged role administrators can change who is in it. When an
  existing group with that name is not role-assignable, setup now stops that step, keeps the current administrator, and
  tells you how to recreate the group.
- **Fixed: wording about deployment rings.** The documentation now says what the code does: a tenant with no recorded
  ring counts as the most restrictive ring.
- **New (off until you switch it on): status telemetry to Invardia.** Every hour PIM can report which jobs ran and whether
  they succeeded, and once a day its version, edition and licence state. Without an install key it is anonymous: no tenant,
  no server name, no error text -- only a failure class and rounded counts. With a Pro install key the reports carry the
  error text with secrets removed, so support can see a failure before you call. Switch it on under Settings > Features
  (*Send status telemetry to Invardia*).
- **New: a ready-made script for the owner of the hub network.** When a private installation peers with a hub network
  that another team owns, setup now writes the script that team runs: it creates the hub side of the peering with
  exactly the name setup expects, can grant the deploy identity the rights it needs, and shows the state of both sides.
  It is safe to run twice and never deletes anything. You can also write it in advance with
  `tools/setup/New-PimHubPrepareScript.ps1`.
- **Changed: the hybrid AD worker never has a public IP address.** The worker writes to Active Directory, so it is treated
  as a Tier-0 machine. Its outbound traffic (Microsoft Graph, the PIM database, updates, Windows Update) now leaves
  through a NAT gateway on its subnet, Azure's implicit outbound access is switched off, and nothing can open a
  connection to it. New installations are built this way. An existing worker moves to the NAT gateway
  when you run `tools/pim-hybrid-worker/Set-PimHybridWorkerEgress.ps1` once. That script moves the same address to the
  NAT gateway, so an allow-list naming it keeps working.
- **New (off until you switch it on): Pro updates from Invardia.** A Pro installation can claim its Invardia install key
  with its licence. Its nightly update can then take signed releases for the ring Invardia has set for it. Before
  anything moves, PIM checks the release's signature against a key built into PIM, the release number (an older,
  validly signed release is never applied again) and the archive checksum. A release that asks for a manual step is
  held. Switch it on under Settings > Features (*Pro updates from Invardia*). The update source is chosen when the update
  job is deployed (`Deploy-PimUpdateJob -UpdateSource Invardia`).
- **New: telemetry opt-out is reported once.** When you switch status telemetry off after it was on, PIM sends one
  "opted out" report and then nothing more. When you switch it back on, it sends one "opted in" report, and nothing from
  the period in between.
- **Fixed: an admin update no longer fails after a membership is removed.** The bookkeeping after a run (deleting
  finished Remove rows, recording failures and commit progress) could fail a run whose changes had already been made. A
  fault there is now a warning that says where it happened. A failed job run also records where it failed (function,
  file and line), so the Jobs page can show it.

## v2.4.490 — Setup in tenants with several subscriptions

- **Fixed: updates and rollbacks during setup always use the installation's own subscription.** In a tenant with several
  Azure subscriptions, the database update, the application roll-out and the automatic rollback could act on whichever
  subscription the Azure CLI had selected. They now always use the subscription the installation was set up with.
- **Fixed: the private DNS zone of a private installation goes to the right subscription.** With the hub network in
  another subscription, the zone for the Container Apps environment is now created in the hub's subscription, next to
  the hub.

## v2.4.489 — Your licence can arrive by itself

- **New (off until you switch it on): request the licence from Invardia automatically.** When no Pro licence is
  installed for this tenant, or yours ends within 30 days, PIM asks Invardia for it every 30 minutes and installs the
  signed file once it is ready. PIM checks the file itself before installing it: the signature, that it is Pro, and
  that it is for this tenant. The Licence page shows where the request stands. PIM sends only the tenant id, its version
  and an installation id. Switch it on under Settings > Features: *Request the licence from Invardia automatically*.
- **Changed:** the Licence page says that a licence must name its tenant
  (as of 2.4.488).

## v2.4.488 — Licences bound to their tenant, guided installation, setup scripts that finish the job

- **Changed: a licence is valid only in the tenant it names.** A licence file must name its tenant.
  Where PIM runs as a managed identity, the tenant is taken from that identity's own sign-in rather than from
  configuration, so a licence copied to another installation does not unlock Pro there. **Upgrade note:** every licence
  issued so far names its tenant, so there is nothing to do.
- **New: guided installation (preview).** `tools/setup/Install-PimManager.ps1` installs the PIM Manager with one
  command from Azure Cloud Shell, signed in as yourself (never a secret), from a short answer file and your licence.
  - Before it changes anything it checks your answers, the licence, your rights, the Azure resource providers, the names
    and Azure SQL in the chosen region.
  - It reports every step and can be resumed where it stopped.
  - A step that needs a higher role than yours ends as a warning with the exact command for the person who has that
    role, and the installation still completes.
- **New: Invardia support access.** `Grant-PimSupportAccess.ps1` gives your Invardia Support app read-only access or
  setup access to this installation. The same command with `-Remove` takes it back.
- **Improved: the access request broker deploys completely.** Given the tenant and an administrator identity, the
  deploy also registers the API, gives the broker its send right on your notification mailbox only, and tells PIM where
  the broker is.
- **Improved: copying settings between environments can keep newer settings.** `Copy-PimSettings.ps1 -MergeKeys`
  keeps the target's own settings keys when you copy from an installation of an older release.
- **Fixed: setup from Linux and Azure Cloud Shell.** The Azure CLI, temporary folders and the database client are now
  found on Linux as on Windows. An installer who is the database's administrator is no longer refused for missing a
  group.

## v2.4.487 — Licences from the new Invardia signer are accepted

- **Licensing: a second trusted signer.** PIM now accepts licences signed by the Invardia licensing key as well as by
  the existing key. Every licence already issued keeps working unchanged. New licences will move to the Invardia key
  after this release is rolled out; the licence file format does not change.
- **Upgrade note:** install this version before you install a licence file issued by the Invardia signer. An older
  version does not recognise that signer and reports the licence as invalid.

## v2.4.486 — The access request API, proven end to end

- **Delivered: let a ticketing system switch an admin account on for a set time (Pro).** The access request API is now
  proven against a live environment: a request enables a disabled admin account for the chosen period, the same
  ticket sent twice opens one window, the status can be read, a cancel switches the account off again, and a proposed
  change waits for an administrator instead of being applied.
- **Changed: one database-admin group per tenant again.** Several environments in one tenant now share the PIM
  database-admin group, because the same administrators look after all of them. Each environment still gets its own
  sign-in app, administrators group and notification mailbox. To give one environment different database admins, name
  its group explicitly at setup.
- **Testing:** the live test for this API runs only against a dedicated test store, and proves that every test object
  it created is removed afterwards, including from the directory's deleted-items bin. No change to the product itself.

## v2.4.485 — Several environments in one tenant; corrected edition lists

- **Fixed: a second environment in the same tenant took over the first one's sign-in app.** Setup now gives every
  environment its own Manager sign-in app, administrators group, database-admin group and notification mailbox
  (`Invoke-PimDeployAll -EnvLabel <name>`). Without a label nothing changes.
- **Fixed: notification mail scoped to the wrong mailbox.** With two environments in one tenant, the second one's send
  right was attached to the first one's mailbox scope. Each mailbox now has its own scope; a scope for another mailbox
  is never reused, and a misplaced send right is moved.
- **Fixed: setup in a tenant with several subscriptions.** The image build now always targets the deployment's
  subscription, a refused SQL server creation stops setup with the real reason (for example a region not accepting new
  servers), and the post-deploy validation signs in with the deployment identity when the engine runs as a managed
  identity -- it rolled back a healthy deployment before.
- **Fixed: MCP sign-in could not finish on a deployed environment.** The check that lets `/mcp` answer sign-in
  discovery now reads the Manager's version from the registry when the image is pinned by digest.
- **Docs: the edition lists are corrected.** PIM for on-premises Active Directory is listed as Pro. Exchange Online is
  no longer listed as a connector -- there is none; the Exchange template pack provides permission groups only. The
  product is hosted on Azure Container Apps.
- **Upgrade note:** none for existing environments.

## v2.4.484 — MCP: the managing tenant's view of its managed tenants (MSP)

- **New (Pro, MSP, preview): two read-only MCP tools on the managing tenant.** `managed_tenants` lists every managed
  tenant with its ring, tags, whether the last publish carried it and how many replicated rows reach it;
  `managed_tenant_reach` shows what one managed tenant receives -- the Replication overview for that tenant. They are
  listed only on the managing tenant and never change anything in a managed tenant. A managed tenant's own drift and
  conformance are not reported back to the managing tenant yet; the tools say so.

## v2.4.483 — MCP sign-in hardened; the access request API describes itself in full

- **Security (MCP preview): the MCP server serves signed-in people only.** The Manager verifies every MCP
  caller's token itself and refuses an application token with no person behind it.
  The MCP server is off by default.
- **Improved: MCP clients can discover the sign-in.** Without a token, `/mcp` now answers `401` with the standard
  pointer to its sign-in metadata instead of redirecting to the login page.
- **Fixed: the access request API's live `openapi.json` lost the request fields.** The description served by the
  broker cut the request schema short, so a connector imported from the live URL showed no fields. It is now served in
  full, identical to the shipped `connectors/json/openapi.json`.
- **Upgrade note:** after the update, re-run `Set-PimManagerMcpAuth.ps1 -Apply` on an environment that uses MCP -- it
  sets the audience the Manager pins tokens to and moves `/mcp` outside the login redirect.

## v2.4.482 — MCP server (preview); updates reach the access request broker

- **Fixed: the access request broker was never updated.** The nightly updater rolled the Manager and every job on the
  PIM image, but no other container app -- so the broker stayed on the version it was deployed with while the rest of
  the environment moved on. Every container app running the PIM image is now updated with the release (a customer's own
  apps in the same resource group are never touched), and a broker that could not be updated fails the update visibly.
- **New (Pro, preview): an MCP server in the Manager.** An AI assistant that speaks the Model Context Protocol can read
  PIM, stage a change and commit its own staged changes -- signed in as the person, within that person's Manager role,
  through the same checks and approvals as the Review & commit page. Nothing is ever activated. Sign-in for MCP clients
  is switched on per environment with `Set-PimManagerMcpAuth.ps1 -Apply`.

## v2.4.481 — Propose standing changes through the access request API (Pro)

- **New: `type: proposal` on the access request API.** ServiceNow or any other system can propose a standing change --
  put an administrator into a PIM group (`group-add`, `delegation-request`, `group-membership`,
  `admin-group-assignment`) -- with who asked and the ticket number. PIM never applies it by itself: it becomes a pending
  change that an administrator reviews and commits, exactly like a change made in the Manager. Activation requests,
  requests where the requester is also the target, and Tier 0/1 changes without a person's review are refused, and while
  the intake is switched off a proposal is rejected with that reason. The request reads `forwarded` once it is handed
  over. The connectors, the OpenAPI document and the reference client cover the new type.

## v2.4.480 — Switch an environment to internal-only; connectors for the access request API

- **New: turn an existing environment internal-only.** The rebuild that already turned internal-only environments into
  external ones now also works the other way (`Rebuild-PimEnvInternal.ps1`). Like before, it plans unless told to apply,
  keeps every resource that holds data (and proves it afterwards), restores the Manager and every job from a capture
  and compares them, and repairs the identities that a recreate replaces. Going internal also publishes the private DNS
  name the Manager needs inside your network. Locking the container registry is done only when you ask, and only when
  the registry has a private endpoint, because image pulls and updates depend on it.
- **Both rebuild directions now restore the Graph permissions** of the recreated identities, and name the leftovers
  (old sign-in reply addresses, old DNS records) you remove by hand.
- **New (Pro): connectors for the access request API** -- a ServiceNow guide (sign-in with a certificate, Flow Designer
  actions, a catalog item, a status mapping), a JSON / Power Automate / Logic Apps guide, the OpenAPI document, and a
  reference client script. A retried call with the same ticket number never creates a second request.
- **New (Pro): `Set-PimRfaBrokerApiAuth.ps1`** lets the access request broker accept Microsoft Entra application tokens
  (until now this needed a manual step after the broker was deployed). Plans unless told to apply.
- **Lower running cost confirmed:** a managed tenant whose signed set did not change now stops in seconds; measured,
  its daily container cost fell from about 13-15 to under 2 (DKK).

## v2.4.479 — Define your own deployment rings; ad-hoc group access; a self-healing hybrid AD sync

- **New: deployment rings you define.** Name the rings and add or remove them (up to ten, 0..9) under Settings >
  Deployment rings or on the managed tenant registry. A ring that a tenant or a row still uses cannot be removed. Every
  ring dropdown offers exactly the defined rings, and hovering a ring shows which managed tenants it reaches.
- **New (Pro): ad-hoc access to another permission group.** In the access request portal a consultant can ask for
  short-term membership of a group they do not have yet (for example when another consultant has to step in). The
  department approves it, and the membership is removed automatically when the time is up (24 hours by default).
  Settings > Access requests chooses which groups may be asked for. Ad-hoc memberships are marked *ad-hoc* in the
  delegation grid and on the Access requests page, so they are never mistaken for delegated access.
- **Fixed: the hybrid AD sync could stop for hours without anyone noticing.** A call to the directory that never
  answered kept the continuous sync waiting forever. Every call now has a time limit, and two watchdogs restart a sync
  that stops making progress. The Hybrid Active Directory settings now show, per worker job, whether it is working.
- **Fixed: a second administrator with the same initials blocked every commit.** The new-admin wizard now refuses an
  account name that is already in use, before anything is staged.
- **The commit says what it changes.** While committing, and when it is done, the dialog lists every change in plain
  words. A refused commit explains the problem in plain words and offers the buttons to fix it in the same dialog.
- **Admin accounts:** select several accounts to link them to a company or a department, extend or set the auto-disable
  date (by months or days), or reset their access. The auto-disable date is a date picker.
- **Easier to find:** Settings are grouped in categories; the commit watcher shows the actual changes and refreshes
  every 10 seconds; "Give a group Entra roles" and "Create an Administrative Unit" moved to Create access; the bulk
  page moved to the bottom of the Access menu; problems open the grid with the affected rows marked; central admins
  show on managed tenants. A single-administrator tenant can allow self-approval (recorded in the audit), and an API
  key can live up to 10 years.

## PIM Activator 1.6.136 (released 2026-10-02)

- A new version number on both channels (test and production); the extension behaves exactly as 1.6.135. Managed
  browsers update on their next extension update check.

## v2.4.478 — Admin bulk actions; access requests and the request API (Pro, not yet deployed)

- **New: act on many administrators at once.** Select administrators in the grid to link them to a company or to their
  internal sponsor department, or to queue a new Temporary Access Pass or a sign-out everywhere for each of them. The
  department column now reads *Department (internal)*: it is the internal sponsor. A company can be internal or
  external; only the people of an external company are treated as consultants.
- **New (Pro): Access requests.** A page for the requests to have a disabled administrator account enabled for a set
  time: approve or deny (any Owner of the department), end a window early, grant an IT override of up to 31 days, and
  answer a company's consultant review on the company's behalf.
- **New (Pro): the access request portal and API.** A separate public portal where a consultant signs in with a one-time
  PIN and asks to have the account enabled, and where a company contact confirms the company's consultants; and a REST
  API for ServiceNow and other systems (an Entra application token or an API key). The portal runs apart from PIM and
  holds no rights in it: PIM collects the requests and decides. Broker settings and API keys are under *Settings > RFA
  broker & API*. Deploying the portal is a separate step and is not done by this update.
## v2.4.477 — See your changes go live; faster commits

- **New: the commit watcher.** After you commit, a small panel follows every change you made until it is live in
  Entra ID or Azure: *saved* (waiting for the engine), *applied* (written, read back next), *live* (confirmed), or
  *waiting* / *failed* with the engine's reason. It checks every 10 seconds, keeps going if you reload the page, and
  stops once nothing is left in flight. Lists that have no object of their own in Entra or Azure show as saved at once.
- **Faster commits.** A commit used to rewrite every row of the list you changed, so one changed administrator in a
  large list meant hundreds of database writes. Only the rows that really changed are written now, and each commit
  logs how long its database part took and how many rows it wrote.
- **Groundwork for consultant management (Pro, not active yet).** Companies can be defined, and administrators carry a
  contact e-mail and a request mode. The jobs that will run company reviews and requests for authorization are in place
  but stay idle until those features are set up.

## v2.4.476 — Clearer setup and update messages

- **Fixed: the updater reported an image digest as the running version.** After a normal roll the running image is
  pinned by digest, and the update log showed that long hash as the "running VERSION". The version is now looked up in
  the registry, or reported as unknown with the reason -- never as a digest.
- **Fixed: opening the SQL build window hid the real reason when Azure refused it.** If a policy forbids public network
  access, the script now stops with Azure's own message and points to the private endpoint, instead of failing later on
  the firewall rule.
- **Mail sender setup: a manual Exchange Administrator assignment must be time-bound.** When the automatic activation is
  refused, the script now explains the manual way (active, time-bound, no longer than requested -- the portal defaults to
  one year). A reused assignment that ends later than requested is reported as standing privilege.
- **Signed-in setup on an Azure Arc or Azure VM host** now tells you exactly how to clear the managed-identity
  variable for the current window only.
- **Managed tenants:** the "unchanged" pull line now names the bundle version.

## PIM Activator 1.6.135 — auto-activate reaches sub-groups (released 2026-09-30)

- **Fixed: a sub-group ticked for auto-activate was never activated.** A permission group nested in a role group only
  appears in the list once the role group is active, and the automatic activation ran just once, when the Activator
  opened — before the sub-group was there. It now runs whenever the list loads, and while ticked sub-groups are still
  waiting for their parent it re-checks every 30 seconds (for up to 10 minutes) and activates each as soon as it appears.
  Each group is tried at most once per opening. Published to the test channel first.
- **Fixed: activating or deactivating several groups at once could fail with "429 Too Many Requests".** Microsoft
  temporarily slows down an account that sends many requests. The Activator now waits as long as Microsoft asks and
  tries again (up to four times, about a minute), for activation, deactivation and Azure roles alike, and shows the wait
  on the row or button instead of failing at once.
- **Fixed: a group that needs approval showed "Activation failed", or "Still not propagated after 20 min".** When a request
  waits for an approver (or one is already open), nothing is granted until it is approved. The Activator now says "waiting
  for approval" and no longer watches for permissions that cannot arrive yet -- on the auto tick, Activate selected and the
  automatic activation. It watches only activations Microsoft actually granted.
- **Fixed: an activated group did not show as "already active" until you switched tabs.** Microsoft's list of active
  memberships lags the grant by a few seconds; the Activator now shows the group as active as soon as Microsoft confirms
  the activation.

## v2.4.475 — Lower running cost for managed tenants; Pro features in their own folders

- **Fixed: a managed tenant re-applied an unchanged bundle on every pull.** Each scheduled pull re-wrote the same
  rows and ran a full engine pass that changed nothing. With a short pull interval that cost a container running
  most of the time. A due pull now compares the managing tenant's signed bundle, its central kill switch and this
  tenant's own pull settings with the last clean apply, and when nothing changed it records "unchanged" and stops.
  A central change still applies on the next due pull. Run now, a redeploy, a retry after a failure and a daily
  safety pass always run in full.
- **Fixed: the scheduler reconciled the same scopes twice in one run.** When a change trigger had just reconciled a
  set of scopes cleanly, the scheduled delta jobs for the same scopes ran again minutes later. They are now recorded
  as covered and run on their next slot. Drift correction keeps its cadence, and the daily full reconcile is
  unchanged.
- **Internal restructuring, no change in behaviour.** The code behind the Pro features (multi-tenant, discovery,
  coverage, access reviews, PIM for Active Directory, the tier-impact report and delegated portal administrators) now
  lives in its own folders next to the shared engine code. The Community code loads each of them only when present,
  and an automated check proves on every build that a copy without them still runs. This prepares the separate
  Community and Pro payloads.

## v2.4.474 — Access map shows the path; change many rows at once

- **Fixed: selecting a group on the Access map now shows its path, with the lines.** Selecting a direct group or a
  permission group used to keep every group it *could* be linked to on screen (hundreds, alphabetically), which pushed
  its real path out of view and left the lines undrawn. Those link targets now appear only while you drag, or when you
  switch on **Show link targets**.
- **New: filter each Access map column** -- **All**, **Assigned** or **Not assigned** -- to find your way through
  hundreds of groups. The selected path is never filtered away.
- **New: change many rows at once.** Select rows in a delegation table and one strip offers **Policy**,
  **Duration (days)**, **Type** and **Auto-extend** (and more under the field picker), with the same values as the
  column itself; Apply changes every selected row and says how many. No scrolling to the column. The explanation of
  Remove / Revoke / Delete is now one click away instead of filling the bar.

## v2.4.473 — Community to Pro without reinstalling; "managing tenant" and "managed tenant"

- **New: upgrade a Community installation to Pro.** Register the Pro licence on the Licence page and the Pro features
  switch on at once. The page then shows one command, `Upgrade-PimToPro.ps1`, that gives the installation the in-cloud
  updater so it receives Pro releases by itself. Until you run it, the Community update keeps working (it used to be
  refused once a licence was registered).
- **Fixed: "Pro" was shown for a licence that unlocks nothing.** A licence for another tenant, or one that is not a Pro
  licence, showed Pro on the page while every Pro feature stayed locked. Such a licence is now refused when you
  register it, and the page, the features and the updater all use the same check.
- **New wording: "managing tenant" and "managed tenant"** replace "MSP master" and "slave" everywhere you read them --
  the Manager, its messages, the mode badge and the documentation. Nothing you have stored or configured changes.
- **Access menu:** *Create Discovered Resources* now sits right under *Create access*.
- **Fixed: a new role-assignable group's first eligibility no longer fails the run** -- for a minute or two Microsoft
  answers it with an error; it is now shown as waiting and applied on the next run.

## v2.4.472 — Nobody loses access by accident: automatic extension you can see and steer

- **Fixed (critical): a permission whose AutoExtend was left empty was never extended**, so it ended when its time ran
  out. An empty AutoExtend now follows a default that is **on** (Settings). A row that says FALSE is still never extended.
- **Extended 14 days before it ends** (was 30). The number of days is a setting (1–90).
- **The access review decides for the people it reviews.** A person kept in their department's review is extended even
  if their row says FALSE; a person, or one of their memberships, removed in the review is not.
- **New: a monthly list of what will be extended.** Each department's owners get the permissions that will be extended in
  the coming month, and the administrators get the whole list. **No answer means extended.** On **My people** the list
  has Approve, Deny (that permission then ends on its date) and Undo.
- **AutoExtend is a picker in the grid**: TRUE, FALSE, or empty = the default.

## v2.4.471 — Ignore an unmanaged admin account; the list can stay closed

- **New: Ignore an unmanaged admin account.** On Admin accounts, each account in the directory that PIM does not manage
  now has **Ignore** next to **Import** (with an optional reason). An ignored account is no longer listed or counted,
  here or on Home, for everyone; nothing changes in the directory. The ignored accounts are listed underneath with who
  ignored them and why, and **Stop ignoring** brings one back.
- **The unmanaged-accounts box stays closed** once you close it, until a new account appears.
- **Fixed: a requested run could be lost.** When two things queued a run at almost the same moment (for example
  **Run now** while the engine was noticing a change), the second could overwrite the first, and that run never happened.
  Queued runs are now added and removed safely, so none is lost.
- **Fixed: a new group's membership no longer fails the run.** For a minute or two after PIM creates a group, adding an
  eligible member can be refused because the group is not visible to PIM yet. That is now shown as waiting (it applies
  on the next run) instead of an unrecognised failure.

## v2.4.470 — Drift shows every extra; Admin accounts shows department owners correctly

- **Fixed: Drift showed nothing for an area with more than five extras.** The safety limit on how much the engine removes
  in one run also applied to the read-only drift check, and it hid the whole list. Every extra is now listed; an area over
  the limit says so, because an automatic run would hold those removals for review instead of making them.
- **Fixed: Admin accounts said a department had "no owners"** after you had opened Reports or Look up a role, although the
  same page mailed those owners. It now always shows them.
- **Fixed: the connectivity check always reported Azure Resource Manager as unreachable.**
- **Fixed: a custom container registry name was not cleaned up** (letters and digits only) when it was set by hand.
- **Fixed: a missing-recipient message on Admin accounts repeated its own advice.**

## v2.4.469 — Invardia PIM Manager branding; refreshed documentation and screenshots

- **New look: the Invardia PIM Manager logo.** The Manager's header shows the logo of the edition it runs as —
  **Community** without a licence, **Pro** with a valid licence — and the browser tab shows the Invardia shield. The
  README, feature catalog and design document carry the logo, and the editions section shows both edition logos.
- **Documentation brought up to date:** every screenshot recaptured (with the new header), plus three new ones — the
  Free vs Pro page, Admin accounts and Settings → Hybrid Active Directory; the README describes the hybrid worker as it
  is now (one service account per tier, server onboarding, your own naming, the live view), the MSP section lists
  revoking sessions everywhere and removing an administrator from all, some or none of the managed tenants, and the
  defaults list the alert-mail behaviour; the feature catalog adds the PIM Activator 1.6.135 improvements and how alerts
  avoid noise.

## v2.4.468 — A stopped run no longer blocks the next one; safer wizards; the full reference template

- **Fixed: after the platform stopped a running job execution, the next runs waited up to 15 minutes.** Only one
  scheduler run may work at a time, and a run the hosting platform ended mid-way kept that right until it expired. A new
  run now asks the platform whether the run holding it is still alive and, only when the platform says it has ended,
  takes over at once and finishes the interrupted work. **Upgrade note:** this needs read access for the scheduler job's
  identity on its own job; re-run the hosting access setup script. Without it, runs behave as before.
- **Fixed: a wizard could stage its changes against an empty table when the table failed to load.** If the server was busy
  or the connection dropped, the wizard treated the table as new and empty; committing that could have replaced the
  table's existing rows. The wizard now says it could not read the table and stages nothing. While it works, the button
  shows it is busy, a line says when it is still waiting for the server, and an error stays on screen.
- **Drift shows what is live in an area you have not defined yet.** An area with no definitions (for example no
  administrative-unit-scoped roles) lists the roles made by hand there. They are
  shown as extras, marked "This area has no definitions yet". PIM still never removes anything from such an area on
  its own; use Keep to take an item under management.
- **The Entra ID reference template now has every role-linked group of the original model:** 37 task groups (for example
  "manage Conditional Access policies" or "revoke sessions") and three more role groups (AI Administrator, Dynamics 365
  Business Central Administrator, Insights Analyst) — 76 groups and 168 role links in all.
- **Faster Home page and job history.** The access map behind the Home tiles is reused while nothing changed, and the
  history of one-off (triggered) runs is kept to the latest 30 instead of growing without end.

## v2.4.467 — Hybrid worker: one service account per tier; Import answers at once

- **Changed: the hybrid worker uses one managed service account per privilege tier.** Group and membership work runs as
  one account, server onboarding as a second one, and every right is granted to each account's permission group rather
  than to the account itself. The setup script creates both accounts, their groups and a group policy that makes the
  server account's permission group a local administrator on the servers you name. **Upgrade note:** re-run the AD setup
  with the server account and servers OU, then re-run the worker's configuration with both account names.
- **Fixed: Import on the unmanaged-admin list looked like it did nothing.** The import itself was quick, but every staged
  row started a full validation and further clicks waited behind it. The button now says "Importing…" at once, errors
  are shown, a burst of imports runs one validation, and an imported account shows "Staged" until it is committed.
- **Discovery places a server's permission group in your L2 administrative unit.**

## v2.4.466 — The live view of the PIM for AD sync shows data; Remove rows are cleared again

- **Fixed: the live view of the hybrid sync stayed empty.** The worker could not reach its settings store from inside the
  continuous loop, so it never sent the live data. It now does.
- **Fixed: a Remove row that found nothing live was never cleared (2.4.464).** The second check that confirms "nothing
  live" could not read its own record, so such rows stayed (safely, but for good). They are now cleared once the second
  check confirms it.

## v2.4.465 — PIM for Active Directory: your own naming in Settings, and a live view of the sync

- **New: Settings → Hybrid Active Directory (PIM for AD).** Define how the hybrid worker recognises the PIM groups that
  also live in your on-premises Active Directory (group marker or a full pattern), how a cloud admin account maps to its
  AD admin account, where new AD groups are created, how the per-server administrator groups are named, the group every
  onboarded server also gets, and accounts that are never removed. Blank fields follow your naming conventions. A preview
  shows the names the worker will use and the groups that match today.
- **New: live view of the continuous sync.** Jobs → hybrid-ad-sync → **Live view** (or the link on the Settings card)
  opens a console that follows every pass: for each group, the members, their time left in AD against the time left on
  the PIM activation, whether the difference is acceptable, and every add, correction and removal — plus a list of the
  latest group changes. The worker only sends this while the view is open.

## v2.4.464 — A Remove row survives a slow read; the hybrid worker handles protected groups and existing servers

- **A committed Remove row survives a slow read.** Microsoft's list can lag a delegation made only seconds
  earlier, so
  a Remove row that finds nothing live is kept until a second check at least
  ten minutes later confirms it; a row that actually revoked something is still cleared at once.
- **Hybrid worker: protected Active Directory groups no longer fail every hour.** Groups that Active Directory protects
  (members of Domain Admins, Schema Admins and similar) reset their own permissions, so the worker may not change their
  display name or description. That cosmetic difference is now left as it is and reported, instead of failing the job
  each hour. Membership — what actually grants access — is unaffected.
- **Hybrid worker: servers already set up by the previous PIM for Active Directory scripts are recognised.** Discovery
  now says that creating such a server's group adopts the existing group rather than making a new one.
- **Hybrid worker: a clearer answer when it lacks rights on a server.** "No access" (the worker is not a local
  administrator there) is now told apart from "unreachable" (the server is off), with one message naming the exact
  group to add the worker's account to.

## v2.4.463 — A new admin gets the Temporary Access Pass straight away

- **Fixed: the first Temporary Access Pass of a new admin was delayed 10–30 minutes.** Microsoft Entra takes a few
  seconds before a just-created account can be given a pass, so the first attempt was refused and the pass only arrived
  with the next run (with an error in the log). PIM now waits briefly and retries within the same run — only for that
  "account not visible yet" answer; any other refusal is reported at once as before.
- **Fixed: server onboarding showed as "not implemented" on environments without a hybrid worker.** When no group is
  marked for Active Directory and no hybrid worker runs, the job now simply reports that there is nothing to onboard.

## v2.4.462 — Commit results you cannot miss; department groups commit reliably

- **Fixed: a new department group could be refused while its assignments were saved.** A department group row was stored
  under its business department's name, so a new group of a department that already had an owner entry was refused as a
  duplicate — after the assignments that use it had already been written. Every later commit was then blocked by
  "not defined" errors and the engine could not apply the assignments. Department group rows are now identified by their
  group tag; existing data is moved to the new identification automatically when the update runs.
- **Safer: "Commit all" writes definitions before assignments**, so a definition that cannot be saved stops the commit
  before any assignment that uses it is written.
- **New: the commit result in the middle of the screen.** Validating and writing show a progress box; a refused or
  failed commit is a **red, pulsing box** that lists the errors and says exactly what was and was not saved; a successful
  commit is a green box with the summary. The result line next to the buttons is still there.

## v2.4.461 — Hybrid worker: server onboarding, and the worker on the Jobs page

- **New: server onboarding on the hybrid worker.** The worker lists the Windows servers in Active Directory, and
  **Discovery** now offers each server that has no PIM group yet — **Create** stages its per-server group in your naming
  convention. Once the group exists, the worker puts it (and, if you set one, your shared "all servers" admin group) into
  that server's **local Administrators**. It only ever adds: nobody is removed from a server's local Administrators. A
  server that is switched off is reported, not treated as a failure. The worker's gMSA needs local administrator rights
  on the servers (the setup script can add it to the group your policy makes local admin).
- **New: the hybrid worker on the Jobs page.** Every on-premises AD job shows where it runs — **on the worker** (green),
  **plan-only** (amber) or **worker not seen** (red) — so a stopped worker is visible at once. The cloud scheduler no
  longer adds its own "not run here" rows to those jobs' history.
- **Changed: custom Manager names.** A custom name is optional. On an environment reachable from the internet it must be
  a public subdomain you own (or keep the default name); a private name (such as `.local`) is refused with the options.
  Private names belong to a Manager in a private network.
- The hybrid worker's setup now defaults to a 4 GB VM.

## v2.4.460 — Hybrid worker: a reviewable plan

- **Better: the hybrid worker's log lists every item.** In plan-only mode (and when live) the group mirror and the
  just-in-time membership sync now write one line per group or member they would change — or changed — with the reason
  (missing in AD, which attribute drifted, active PIM assignment, no active assignment). The continuous sync writes a
  plan again only when it changes, so the log stays readable.
- **Quieter: nested groups.** A group that is a member of a PIM group is skipped as before, now without an error line in
  the worker log on every pass.

## v2.4.459 — Hybrid worker fix

- **Fixed: the hybrid worker's Active Directory group calls.** In 2.4.458 every AD group call of the hybrid worker
  failed, so the group mirror and the just-in-time membership sync could not run (they reported the error; nothing was
  changed in AD). Found by the first plan-only run on a real worker; covered by a new test that drives the real AD
  calls.

## v2.4.458 — The hybrid worker for on-premises Active Directory, Import all templates

- **New: the hybrid worker (preview).** A small domain-joined Windows server that applies PIM's on-premises Active
  Directory work, running as a group managed service account (gMSA) — no stored password:
  - admin accounts in AD, created and updated from the admins you manage in the Manager;
  - **PIM for AD**: every PIM group marked for Active Directory is mirrored to an AD group of the same name, and the
    people who have **activated** that PIM group are put into the AD group **within seconds** — the sync runs
    continuously, not on a schedule. When the forest supports time-limited membership, the AD membership expires with
    the activation. Only accounts PIM manages are ever removed from those groups.
  - It runs in its own network that you can disconnect in one step, reads its data with its own managed identity, and
    updates itself to the version your update ring approves. A plan-only mode shows what it would change before it
    changes anything. Setup scripts are in `tools/pim-hybrid-worker`.
  - On-premises Active Directory is a **Pro** feature.
- **New: Import all** on the permission templates, and a new quick-start template with the Entra ID role groups of the
  reference set, imported with **your** naming convention.
- **New: Access → Create Discovered Resources** — straight to the new resources Discovery found, ready to create.
- **New: a custom host name for the Manager** (setup script); mail links use it once configured.
- **Upgrade note:** nothing to do. Without a hybrid worker, the new AD jobs report that one is required only when you
  have defined AD work; otherwise they have nothing to do.

## v2.4.457 — A faster Manager: Home, Jobs and the audit trail

- **Faster: the Home page.** The jobs tile read the job scope once for every job and scanned the whole run history per
  job, and the validation tile re-ran the full validation on every visit. The scope is now read once, the history is
  grouped once, and the validation tile reuses the result of the last run until the definitions change. Measured on a
  test environment: Home went from 4–6 seconds to 1–3 seconds, and the Jobs page from 1.6 to about 0.7 seconds.
- **Faster: the recent configuration changes on the Commit page.** They were found with a free-text search that built a
  change summary for every audit event in the month (7 seconds). They are now asked for by action, filtered in the
  database, in a quarter of a second.
- **Faster: the Audit tab.** The before/after details are read only for the page on screen, not for every event in the
  window (about a third faster).
- Because the Manager answers one request at a time, each of these also shortens the wait of everything queued behind it.
- **Fewer throttled Graph reads.** When Microsoft Graph starts throttling a large batched read, PIM now sends smaller
  batches (20, then 10, then 5 per round-trip) instead of full ones. On a test tenant, 712 PIM for Groups reads drew 37
  throttled answers instead of 444, needed no one-by-one fallbacks (49 before), and finished sooner (251 s instead of
  284 s). The total time is still set by the tenant's own Graph limits.
- **Upgrade note:** none.

## v2.4.456 — Import brings back an admin's memberships

- **Fixed: Import of an unmanaged admin now offers the admin's group memberships.** In 2.4.455 the memberships came only
  from the drift check, which does not list the access of accounts PIM does not manage, so Import offered the account
  alone. Import now reads the account's current PIM group memberships and offers a row to keep each one (in groups PIM
  manages).
- **Upgrade note:** none.

## v2.4.455 — Stop managing and re-import admins; Administrative Units in drift and Discovery

- **Stop managing an admin.** On Admin accounts (and on an admin in the Access map) **Stop managing** takes the admin out of
  PIM: the admin's definition and every access row naming the admin (by sign-in name or short user name, in any letter case)
  are staged for removal, and the name is taken out of owner, sponsor, approver and notify fields (other names stay).
  **Nothing changes in Entra**: the account is not disabled or deleted, and the access it holds stays. To take the access
  away as well, use **Mark for manual removal** (offboarding).
- **Import an unmanaged admin.** Admin accounts now lists the admin accounts that exist in the directory but not in PIM,
  each with **Import**: the admin's definition is read from the account itself, and the rows that keep the access it holds
  today come from the latest drift check. Both are staged for Review & commit.
- **Administrative Units in drift.** An Administrative Unit that exists in the tenant but not in PIM can now be **kept** from
  the Drift page (its definition is staged under its name). An AU-scoped role on a PIM group can be kept too, once PIM
  defines that AU. PIM never deletes an Administrative Unit; remove it in Entra if it should go.
- **Administrative Units in Discovery.** New Administrative Units appear in the Discovery inbox; **Create** stages their
  definition.
- **Authoring.** A new **Create an Administrative Unit** card defines an AU and can give a group Entra roles inside it, and
  **Give a group one or more Entra roles** can now limit the roles to chosen Administrative Units.
- **Fixed:** **Import administrators** now accepts the format its own example shows (`upn;Display Name;Department`, no
  header line).
- **Upgrade note:** none.

## v2.4.454 — Removing one access in a review now removes it; a faster Manager and fewer throttled reads

- **Removing one access in an access review.**
  The review
  stages the same targeted removal as "Remove access" on the delegation grid: once committed, PIM removes exactly that
  membership and clears the row.
- **The Manager stays responsive while it checks permissions.** The permission check on the Overview page is kept for five
  minutes instead of running on every visit; **Verify permissions** still checks at once. Every other page waited while it
  ran, which could leave a wizard waiting for its data. The audit trail also answers much faster: it prepares the
  before/after summary only for the entries on screen (all of them only while you search), and Pending changes, which
  shows the latest saves from it, no longer holds up a commit.
- **Fewer throttled Graph reads.** When Microsoft Graph asks PIM to slow down, PIM now pauses between batches instead of
  sending the next one straight away, so large reads (group memberships and group policies in the drift check) finish
  with far fewer retries.
- **Upgrade note:** for a one-access removal staged with 2.4.453 and already committed, check the membership and remove
  it again with 2.4.454 (or use Delete on the Drift page).

## v2.4.453 — Remove one access in a review, act on configuration drift, and a drift mail on your schedule

- **A reviewer can remove one access instead of the whole account.** In a department access review, tick the access a
  person no longer needs and choose Remove: only those memberships are staged for removal (an administrator carries them
  out under Review & commit) and the account keeps the rest. Remove with nothing ticked still removes the whole account
  through the offboarding approval, as before. With two approvers in parallel, both removals are combined; a whole-account
  Remove wins.
- **Unanswered reviews can request removal.** A review rule now has "Not answered: keep access / request removal". With
  request removal, every person still undecided when the reminders are spent gets an offboarding approval request that a
  PIM administrator approves or denies. The default is unchanged: undecided people keep their access.
- **Access reviews are only per department.** A group row's review cycle no longer creates a Microsoft Entra access review
  per group. Reviews that were created earlier are left in place, with their history, until you remove them in Entra.
- **Configuration drift: Delete, Keep or Ignore.** On the Drift page, an extra item (in the tenant, not in PIM) can be
  **deleted** (its removal is queued with the same safeguards as Review current delegations and runs once committed) or
  **kept** (the PIM row that defines it is staged, so PIM manages it from then on). **Ignore** is one click now, and ignored
  items can be re-added. All three work on one item or on the ticked items.
- **The drift mail follows a cadence.** The drift alert mail goes out monthly by default; a SuperAdmin can change it to
  daily, weekly or quarterly on the Drift page. The drift check itself still runs every few hours and the page always shows
  the latest result.
- **Upgrade note:** none. Drift mail now arrives monthly unless you choose another cadence.

## v2.4.452 — Approvals are used once, and test runs are named as tests in the audit trail

- **An approved policy change set is used once.** Any run that applies the change set uses up the approval, also a run that no longer needs
  the approval (for example because the limits were raised in the meantime).
  Each approval covers exactly one change set.
- **Automated test runs no longer appear under a person's name.** A locally started Manager can be given a label, and every
  record it writes (audit trail, approvals, queued actions, change history) then says it was that automation, acting as
  the signed-in account. Permissions are unchanged, and a hosted Manager always records the real signed-in person.

## v2.4.451 — A managed tenant's first pull no longer reports a failure for something that is only waiting

- **A managed tenant no longer records a failed pull when an item is only waiting.** On the first pull, a new group and
  its membership arrive together; the membership waits a moment for the group and applies on the next run. The pull used
  to be recorded as failed for that. It is now recorded as successful and says what is waiting, exactly as the scheduled
  jobs already did. An item that keeps waiting past its limit is still reported as a failure.

## v2.4.450 — Access reviews list each account's access, and nobody reviews their own account

- **Each person in a department review now shows the access it holds.** When an admin was defined by its short account
  name, the review listed the person with no access and under a name a Remove could not act on. The review now names the
  full sign-in name and finds its access.
- **A reviewer never decides on their own admin account.** Another reviewer or a SuperAdmin decides it.

## v2.4.449 — Review mails reach reviewers who sign in with an admin account

- **A reviewer who signs in with an admin account now gets the review mail.** Admin accounts have no mailbox, so the
  review and reminder mails go where PIM sends all mail about that account: its forward address, or its department's
  owners.

## v2.4.448 — Department access reviews run in PIM

- **A department's review now covers its people, not a list of groups.** Each round lists every admin account of the
  department with the access it holds. The reviewers decide **Keep** or **Remove** for each person on **My people**,
  which also works for reviewers who have no other role in the Manager.
- **With two approvers,** parallel means both decide and any Remove wins; serial means approver 1 decides first and
  approver 2 has the final word, seeing approver 1's decision.
- **A review nobody answers is chased.** After the due date the reviewers get a reminder every week, three times, then the
  alert recipients are told and the round closes. Undecided people keep their access.
- **A senior administrator can decide any open person** on the Access reviews page (Override: keep / remove), and every
  decision is recorded in the audit trail.
- **Remove never removes anything directly.** It raises the same removal request as My people, which a PIM administrator
  approves.
- Why the change: Microsoft Entra access reviews cannot review a department's people across several groups without the
  Entra ID Governance licence, and cannot repeat more often than weekly.

## v2.4.447 — Access reviews per department

- **Access reviews now run per department, from review rules.** On the Access reviews page, **Review rules** sets a
  default rule and, per department, the default, **Off** (the department opts out) or its own rule. A rule sets how often
  the department is reviewed (any number of days), how long each round stays open, the reviewers (empty = the department
  owner), and 1 or 2 approvers, either **parallel** (both at once; the first decision counts) or **serial** (approver 1,
  then approver 2). Each round reviews every group of the department. A member nobody decides on keeps their access, and
  decisions are never applied automatically.
- **A department without an owner is reported every day** to the alert recipients, until someone names an owner.
- The review rules are Pro and are changed by a senior administrator; every change is recorded in the audit trail.

## v2.4.446 — Discovery: one list, Create or Ignore

- **Discovery is now one simple list** of what is in your tenant and not yet in PIM: Azure management groups and
  subscriptions, Power BI workspaces, and new Entra ID, Defender XDR and Intune roles. Each row has **Create** and
  **Ignore**. Tick several similar items, or a whole kind, and create or ignore them in one click.
- **Create** turns an Azure scope or Power BI workspace into a permission group, named by your naming convention at the
  right level, and puts it in Review & commit for you to check. A new role is accepted into the role catalog. Nothing is
  granted to anyone.
- **Ignore** hides an item with one click. The **Ignored** view lists them, with who ignored them and when, and **Re-add**
  brings one back.
- Before this, the page compared the tenant with one baseline that could only be reset for everything at once, and items
  the daily discovery did not create were never shown again.

### No alerts while a commit is rolling out

- **A commit is given time to finish before anything is reported.** A commit is applied over several engine runs: groups
  first, then memberships, owners and policies. For 45 minutes after a change, a failed run or drift is not emailed. If it
  is still there afterwards, the alert is sent then. A change waiting for your approval is still reported at once.
- **Duplicate Defender XDR roles are now removed on the next run,** also when a group is already bound to one of the copies.

## v2.4.445 — Fewer, clearer alert emails

- **The same drift is no longer emailed every few hours.** An unchanged drift report is sent once, then at most once a day
  as a reminder while it lasts. A change in the drift is sent at once. The same applies to a job that keeps failing in the
  same way.
- **Drift reports name what they found.** An Azure assignment that PIM does not manage used to read "group  -> Azure role
  ''". It now names the account or group and the role.
- **Duplicate Defender XDR roles are cleaned up.** When Defender answers the creation of a custom role slowly, PIM could
  create it a second time, and then refused to use either. PIM now waits for a role it has just created, and removes an
  extra copy it made itself when only one copy is in use. Roles you created, and copies in use, are never removed.

## v2.4.444 — Setup and engine fixes found by the live tests

- **The notification mailbox step waits out a Microsoft delay.** Right after its permission is granted, Microsoft can
  refuse the role check once. The step now retries for a few minutes before reporting the environment as unable to
  send mail.
- **A brand-new account or group no longer fails the engine run.** When the engine assigns a role to a principal it
  created moments earlier, Microsoft can briefly answer "not found". This is now recognised as a short wait that the
  next run completes, not as an unexplained failure. The same applies to a new group's PIM policy, which Microsoft can
  refuse to update for a few minutes after the group is created.
- **The community updater finds your installation reliably.** Test runs no longer leave a saved deployment behind, so
  `Update-PimCommunity.ps1` never has to choose between your installation and a test.

## v2.4.443 — Azure delegation levels follow your management-group layers

- **The Create wizard sets the level of an Azure permission group from where its scope sits.** It uses the Cloud
  Adoption Framework layers: the tenant root management group is L3, and each layer below it is one more. A subscription
  is one below its management group and a resource group one below that, up to L9. The preview says where the level came
  from. When the scope is not in the known tree, the wizard uses the role as before and says so.
- **Changing who reviews an access review now works.** The change was sent in a form Microsoft does not accept for
  review definitions. It now sends the whole definition with the new reviewers, and checks the result.
- **An emergency override ends on time**, also when its expiry falls while other work is running. Approval is put back
  on the next run.

### Free and Pro

- **The free edition now shows what Pro adds.** Every Pro page is listed in the menu, dimmed and marked **PRO**. Opening
  one shows a comparison of the free and Pro editions, with a button to buy Pro and a link to register a licence file.
  Pages that are free apart from one Pro function keep their notice on the page. Nothing changes on a licensed
  installation.
- **MSP is always part of Pro.** A managing (MSP) tenant can no longer be set up on the free community edition. An
  installation that an older release recorded that way now runs as a free single tenant, and says so.
- **Updates of the free edition are recognised from the installation itself.** A roll that no release ring governs is
  allowed only when the environment holds no Pro licence, and it is recorded in the audit trail. A licensed environment
  always follows its release ring.

### Deployment fixes

- **The community edition updates with one command.** `tools\setup\Update-PimCommunity.ps1 -Apply` pulls the latest
  release from GitHub and re-runs your deploy with the parameters it was installed with. A successful deploy saves
  those parameters on the machine that ran it (never a secret). Without `-Apply` it shows which version it would move
  to and the plan, and changes nothing. A clone with local changes is left alone.

- **A new installation now sets up its notification mailbox.** The one-command deploy stopped at the mailbox step
  whenever a sender address was given, and the deploy identity lacked the right to give itself the short, time-bound
  Exchange role it needs for that step. Both are fixed. A deploy identity created with an older release gets the missing
  right on its next deploy, so nobody has to grant it by hand.
- **Upgrade note:** the deploy identity now also holds `RoleManagement.ReadWrite.Directory`. Re-running
  `New-PimDeployIdentity.ps1 -GrantGraph -Apply` adds it; the deploy also adds it by itself when it is missing.

### Security and reliability fixes from a code review

- **Delegated administrators are held to their ceiling by what a change grants.** An assignment
  is checked against the stored definition of every group it names and against the role or scope itself: a directory
  role is tier 0, an Azure assignment's scope must sit under the department's scopes. Columns an entity does not have
  are refused. A delegated administrator changing an admin account may only edit descriptive fields and extend the
  end date within the owner limit; removing an admin goes through the offboard approval. An offboard raised by a
  delegated administrator is checked before any approval is created.
- **Staged changes lock their rows at commit too.** A commit that changes a row another administrator has staged is
  refused, whatever the second-approver setting. With the second approver on "sensitive", direct edits are checked as
  well. A staged removal, or a change that clears a field, is no longer counted as done too early. An administrator can
  discard a colleague's staged change, with a reason that is recorded.
- **Staged edits are no longer lost** when they are made while the page is sharing earlier edits, when someone else
  staged first, or when a colleague holds one of the rows. Discard now says when it did not work.
- **Break-glass accounts are protected in every direction.** A central session revoke that names an account by
  sign-in name is checked against a break-glass list kept by object id. A managed tenant revokes sessions only for the
  central admin it holds, never for its own admin with the same name.
- **Choosing managed tenants is strict.** A tenant list with anything that is not a tenant id is refused;
  a rename honours the list, and cancelling an authorisation cancels only the one chosen.
- **Mail links use the Manager's own address,** never one taken from a request header.
- **The daily target check no longer reports a subscription it cannot read as deleted,** and a failed read fails the
  run instead of reporting "nothing checked".
- Smaller fixes: the owner page reads owners separated by `|`; a scoped administrator's My people actions follow
  their portal profile; pending changes, and every value the Manager saves, keep their dates exactly (a date and time
  is no longer rewritten in the server's regional format); the engine's "nothing defined" safety stop no longer
  ends the run with an error.

## v2.4.442 — The Access map is tested at every option; reviews go through the engine

- **The Access map is now checked in a real browser at every option**: every kind of box, the focus toggle, the
  overview, search, the risk overlay, removing access, three screen widths, export and print. Each time, every line
  must connect the right boxes and sit exactly on them.
- **Access-review decisions and reviewer changes are carried out by the engine.** The Manager records the decision
  and starts the engine, which applies it within moments and checks it took effect. The Manager itself no longer needs
  permission to change access reviews, so a correctly set-up environment no longer refuses these buttons.

## v2.4.441 — Two checks in the Manager run in full

- **Acknowledging a warning is validated in full:** the Manager checks the reason, the end
  date and the complete check the engine applies.
- **Fixed: the import check reads the tenant's cached lists** (roles, groups and scopes) as intended, instead of
  skipping that step.
- The whole test suite is green again.

## v2.4.440 — The community edition installs as the README says

- **Fixed: a new community installation no longer stops half-way.** It was refused at the code step as "deployed, but
  no updater", although the community edition has no updater by design, and it then ended as failed because a check
  that is not shipped publicly could not run. A community installation now finishes, and checks itself: the Manager
  is running its latest revision, the page answers behind sign-in, and the engine job exists.
- **The install command in the README now works as written.** It names who may sign in to the Manager, which is
  required, and a dry run says so if you leave it out.
- Proven end to end on a fresh tenant: installed from the README, the engine running every five minutes, and a first
  delegation applied.

## v2.4.439 — Delegated administration: department owners manage what is theirs

- **Department owners can delegate on their own resources.** Give a department its Azure scopes (a subscription or a
  management group) in the new **AzureScopes** column. Its owners can then create and change the Azure permission
  groups of their department under those scopes — at level 3 and below — and stage and commit them themselves. They
  cannot touch another department, anything at level 2 or above, tier 0, or who owns which department. Every refusal
  is recorded in the audit trail.
- A department owner needs no Manager administrator role for this; the portal shows them as **Delegated**. An
  explicit delegated profile, where you have set one, still decides instead. Delegated administration is part of Pro.
- A department with no Azure scopes gives its owners no Azure rights at all.

## v2.4.438 — Department owners review their people

- **Keep, Extend or Remove.** On **My people** a department owner can now confirm that a person still needs their
  access (**Keep**), make it last longer (**Extend**), or ask for it to be taken away (**Remove**). A removal is a
  request: a PIM administrator approves it, and until then nothing changes. The page shows when each person was last
  confirmed and who is due for review.
- **A regular review by mail.** The new **owner review** job mails each department's owners the list of their people
  with a link to My people. It is **off** until you turn it on under **Jobs**; its interval (90 days by default) is the
  review cycle.

## v2.4.437 — Managed tenants act on the master's decisions

- **Fixed:** a managed tenant carries out every removal, rename and session revoke from the MSP master;
  only decisions older than 30 days are
  ignored, as designed.

## v2.4.436 — Removing an administrator on the MSP master reaches the tenants you choose

- **MSP: remove an administrator everywhere, in some tenants, or nowhere.** When you remove a replicated administrator
  (or any replicated row) on the MSP master, the Manager asks whether to remove it in the managed tenants too — in
  every tenant that has it, or only in the tenants you pick. A tenant that is not chosen keeps it and reports it.
- A managed tenant now carries out the removal of an administrator, together with that administrator's memberships.
- An offboard (an auto-disable date) set on the master still reaches every managed tenant the administrator reaches,
  without asking — the safe default when someone leaves.
- **Upgrade note:** removals recorded on the master in the last 30 days are carried out on the next pull after this
  release, including administrators.

## v2.4.435 — My people: department owners extend access before it ends

- **New page: My people.** A department owner sees the people in the departments they own and the day each
  person's privileged access ends. If someone still needs it, the owner picks a later date (or +30 / +90 days) and
  clicks Extend — no one else needs to approve an extension. An owner can only make access last longer, never
  shorter, and at most a year ahead by default. Every extension is recorded in the audit trail.
- **A reminder two days before.** The owner now also gets a reminder two days before a person's access ends, and the
  mail's link opens My people at that person.
- **Central removals, renames and session revokes reach managed tenants.** On the first
  publish after this release, removals recorded on the master in the last 30 days are delivered and carried out.

## v2.4.434 — A central session revoke is recorded the same way everywhere

- A managed tenant now records a session revoke it has carried out under the same identity whichever PowerShell
  edition it runs on, so it is never carried out twice.

## v2.4.433 — Revoking an admin's sessions centrally reaches every managed tenant

- **MSP: one revoke, every tenant.** When you revoke an administrator's sign-in sessions on the MSP master, the
  Manager now asks whether to revoke them in the managed tenants as well. Say yes, and each managed tenant revokes
  the sessions of its own account for that administrator the next time it collects the signed bundle — no approval
  is needed in each tenant. This matters most when someone leaves.
- Each tenant carries out a revoke once, and a later revoke of the same person is carried out again. Break-glass
  accounts are still never revoked.
- Removing the administrator right after revoking keeps the revoke that is on its way.

## v2.4.432 — A daily reminder of changes nobody committed

- **New daily job: pending check.**
  - It finds work that was started and never finished: changes staged under **Pending changes**, and queued actions
    such as a TAP re-issue or a session revoke, that have waited for more than a day without being committed.
  - It says who staged them and how long they have waited.
- **Mail.** The list is mailed to your alert recipients with a link to **Pending changes**. You can switch the mail off
  under **Alerting** ("Changes staged or queued more than a day ago and never committed").
- **Your schedule.** A SuperAdmin can change the interval, or turn the job off, on the **Jobs** page.
- Changes that were committed but have not reached the tenant are still checked every 30 minutes by the existing
  convergence check.

## v2.4.431 — A daily check that your delegations still point at things that exist

- **New daily job: target check.**
  - It checks that every Azure resource, resource group, subscription and management group your delegations point at
    still exists, and that the Azure roles and Entra roles they grant still exist.
  - Anything that no longer exists is listed at the top of **Coverage & gaps**, with the delegations that point at it.
    You decide whether to remove them; PIM never removes anything by itself.
  - Something PIM cannot read is shown as "could not be verified", never as gone.
- **Mail when something disappears.** New findings are mailed once to your alert recipients. You can switch the mail off
  under **Alerting** ("Delegations whose Azure resource or role no longer exists").
- **Your schedule.** The job runs daily. A SuperAdmin can change the interval, or turn the job off, on the **Jobs**
  page.

## v2.4.430 — Every mail links to the right page; drift says what differs, and findings can be ignored

- **Every PIM mail has an "Open in PIM Manager" button**, including mail templates you customised earlier. It opens
  the page the mail is about: Drift, Coverage & gaps, Admin accounts, Access reviews, Approvals.
  - The review reminder's "Review now" button now works.
  - Mails that deliver a sign-in credential carry no link.
  - A hosted Manager records its own address the first time someone signs in. You can set another address with the
    `ManagerUrl` setting.
- **Drift says what differs.** A "changed" finding now shows the field and its current and desired values, for example
  `AssignmentType: Eligible -> Active`, on the Drift page. The drift alert mail now lists the findings themselves, not
  only their counts.
- **Ignore a drift finding.** An Admin can ignore a finding, and must give a reason. It then disappears from the counts,
  the page and the drift mail. Ignored findings are listed separately, with who ignored them, when and why, and can be
  un-ignored. PIM's own changes are not affected.

## v2.4.429 — PIM only touches what you define; policy holds come with a change-board spreadsheet

- **PIM changes only what your data defines.**
  - Earlier versions applied the default policy template to every group with the managed name prefix and to every
    directory role, even when nothing in your data named them. Next to an older engine, or next to groups and roles
    managed by hand, that could overwrite policies someone else looks after.
  - A policy is now changed only for a group your data defines, or a role an assignment names.
  - Nothing can turn the old behaviour back on.
- **An empty environment changes nothing.** When your data defines no admins, groups or assignments at all, the engine
  skips every job step and writes nothing.
- **A spreadsheet your change board can approve.**
  - When a large policy change is held for approval, the alert mail now carries an Excel file with every policy and
    setting: current value, new value, and whether it tightens or loosens.
  - A summary sheet gives the totals, the reasons and how to approve.
  - The same file can be downloaded from **Reviews & controls › Approvals** (**Download for change board**).
- **Upgrade note:** when this version starts, policies on groups and roles your data does not define are no longer
  managed and are left exactly as they are. A policy change that was held only because of those groups or roles
  disappears from Approvals.

## v2.4.428 — Pending changes are shared by every administrator, locked per row, with an optional second approver

- **Pending changes are shared.**
  - A staged change is now stored in the environment's database, not only in the browser that made it.
  - Every administrator sees the same Pending changes, updated every few seconds without a reload.
  - Each card says who staged each change.
- **Locked per row.** When one administrator has staged a change to a row, nobody else can change or unstage that row
  until it is committed or they discard it. You are told who holds it.
- **Commit and discard.**
  - A commit includes every staged change, and asks first when some were staged by colleagues.
  - Committed changes leave everyone's view.
  - **Cancel all pending** now discards only your own changes; your colleagues' stay.
- **Optional second approver** (Pending changes, SuperAdmin):
  - **off** (the default): anyone may commit what they staged.
  - **sensitive**: a sensitive change must be committed by a different administrator than the one who staged it.
  - **all**: every change must be committed by a different administrator than the one who staged it.
  - A refused change stays staged and visible, so a colleague can review and commit it.
- **Upgrade note:** changes you had staged in your browser before this version are sent to the shared queue the first
  time you open the Manager.

## v2.4.427 — The permission check reads the mail sender before judging it

- **Overview › permission check no longer says "no mail sender configured" after the Manager restarts.**
  - The sender mailbox is loaded from the store when it is first needed. The permission check ran before that
    happened, so it read the sender as empty.
  - The check now loads the sender first.
- **Clearer wording when only mail is affected.** A mail problem is no longer described as the engine "missing
  REQUIRED permissions".

## v2.4.426 — Commits no longer blame "another administrator" for the engine's own work; the permission check stops false alarms

- **Pending changes › Commit re-applies your edits automatically when the stored rows moved underneath you.**
  - The stored rows can change without another person: for example, the engine clears a Remove row once it has
    applied it, or a queued change lands.
  - Your next commit was then refused with "another administrator changed …", and you had to reload the page.
  - The Manager now re-reads the changed data, re-applies your edits on top and commits, with no reload and no
    dialog.
  - You are only asked when one of your own edits touches a row that really changed. It retries once, never in a
    loop.
- **Overview › permission check no longer reports false blockers.**
  - **Azure:** it now asks Azure which roles the engine identity actually holds, including roles inherited from
    management groups. It no longer says "no Azure role-management scope" when the engine has User Access
    Administrator at the tenant root.
  - **Mail:** it now counts mail as working when the most recent real alert was delivered, and as failing when the
    most recent attempt failed. It no longer always says "not verified".

## v2.4.425 — Access map lines stay put in a Remove session; admins scheduled for later no longer raise convergence failures

- **Access map: clicking Remove access (or Give access) twice no longer throws the lines across the board.**
  - The second click drew the lines while the panel under the board was briefly short. The panel then grew back to
    the same height, so nothing redrew them.
  - The lines were scaled into the wrong box and slid into the group column.
  - The board now redraws its lines once more, after the layout has settled, and whenever its own size changes.
- **Jobs › verify-convergence no longer fails for an admin who does not exist yet.**
  - When an admin was scheduled to be created on a future date, their group memberships were planned straight away,
    for an account that did not exist yet.
  - After the grace window, the check reported them as "exist in the Manager but NOT in the tenant".
  - Those memberships now wait for the account. They are applied on the first run after the account is created.

## v2.4.424 — The permission check works on hosted environments and tells you how to fix it; the Access map keeps its lines

- **Overview › permission check now actually checks.**
  - On a hosted environment the check always said "Permissions could not be checked". The Manager could not work out
    which identity it runs as, so it never read a single permission.
  - It now finds the identity from its own sign-in token. It then checks the **engine's** identity, the one that
    applies your changes, rather than the Manager's own read-only identity.
  - When the check cannot run, the banner now says why.
- **A way to fix missing permissions.** When the engine is missing a permission, the banner now shows a ready-to-run
  PowerShell script with a **Copy** button. The script grants exactly the missing permissions to the engine identity.
  A Global Administrator runs it once. The portal cannot grant permissions itself, on purpose: an identity that can
  grant permissions could give itself anything.
- **Access map: selecting a permission group shows the lines to the people.** After you clicked a box, the pointer
  was still resting on it, and hovering only lit the lines touching that box. The lines from people to their groups
  faded almost out of sight. Hovering a box now lights its whole path, from the people through to the permissions.

## v2.4.423 — Approvals keeps its held changes; Reset TAP always answers

- **Held policy changes stay visible under Approvals.**
  - After anyone had opened Access reviews, the Approvals page stopped showing held policy changes. That lasted
    until the Manager restarted, and no held change set could be approved from the page in the meantime.
  - Opening Access reviews no longer affects the approval page.
- **Reset TAP always answers.**
  - Clicking Reset TAP in Accounts & TAP before the list below it had finished loading did nothing at all.
  - It now finds the admin anyway. If the admin really cannot be found, it says so.

## v2.4.422 — the rename works end to end; the right permission for access reviews

- **Renaming a group now really reaches Entra ID.** 2.4.421 recorded the former name, but a step that prepares the
  groups for the engine dropped it, so a rename still made a second group. The former name now reaches the engine,
  and the engine renames the group it already has.
- **Access reviews need `AccessReview.ReadWrite.All`.** 2.4.421 granted a narrower permission that Microsoft does
  not accept for creating a review. The deployment now grants the one Microsoft documents for that call. It is
  broader than the reviews PIM creates: it also covers reading and changing other reviews.
  **Upgrade note:** it takes effect when the hosting permissions are granted again. Once granted, reviews are
  created for every group with a review cycle, and they mail their reviewers.
- **Reset TAP is no longer offered where it cannot work.** In Accounts & TAP, on an environment without a mail
  sender, the button was enabled and the click was then refused. It is now disabled and says why: a pass is only
  ever mailed, so it needs the sender mailbox.

## v2.4.421 — a rename renames, and four quieter fixes

- **Renaming a group or an Administrative Unit now renames it in Entra ID.**
  - A new name reaches the group that already exists in Entra ID, never
    a *second* group.
  - The Manager now remembers the former name. That covers the Rename button in All records and a direct edit of
    the name. The engine then renames the group or AU it already has: the same object, with its members and roles.
  - **Upgrade note:** check Entra ID for an old copy of a group renamed on an earlier version, and remove it
    by hand.
- **Access reviews can be created.**
  - The engine creates a quarterly (or other) review for every group whose row has a review cycle, but it was
    only ever granted *read* access to reviews. Every such run failed with "the engine identity lacks a permission".
  - The deployment now grants the narrowest permission that creates reviews of group membership.
  - **Upgrade note:** existing environments get it when the hosting permissions are granted again. Once granted,
    reviews are created, and they mail their reviewers.
- **A new admin's Temporary Access Pass no longer fails the run.** The pass and the account are made by two jobs
  on their own schedules. When the pass job came first, the run was marked failed. It now waits for the account
  and issues the pass on its next run.
- **A tenant that allows no guest invitations gets a clear answer.** The engine used to retry the invitation three
  times and then report an unexplained failure. It now stops at once and names the External collaboration setting
  to change.

## v2.4.420 — what the new daily live test found, fixed

A new end-to-end test drives every feature against a real test tenant, both through the engine and through the Manager
in a browser. Its first runs found these, all fixed:

- **A revoke is checked, not assumed.**
  - **Sign-in session revoke:** the result is now confirmed by reading the moment from which the user's sessions are
    valid. It used to be recorded as "not verifiable".
  - **Deleted principal:** a revoke for an account or group deleted after the list was read now completes as done,
    because a deleted principal holds no role. It used to fail after three attempts. It still fails if the object is
    only temporarily not found.
- **A brand-new account or group is no longer a failed run.** A role given to a principal created minutes earlier can
  be refused while Entra ID catches up. The run now shows it as *waiting* and applies it on the next run. It used to
  mark the whole run failed.
- **Pending changes says what a change is.**
  - Each changed row leads with its name.
  - A group deletion says it "will be DELETED in Entra ID on the next engine run".
  - Small change sets open their details.
  - All records marks an edited record type as pending straight away.
- **Times are right.** On a server set to a local time zone, queued changes showed times hours off, some "applied"
  before they were requested. Every time is now stored in UTC and shown in one format, for example
  "2026-09-24 04:06 UTC".
- **The Home permission banner** no longer hangs on "Checking permissions…" when the check cannot run. It says nothing
  was checked.
- **Screens use the names in the menu.**
  - Help text now says "Pending changes" and "Review current delegations", the names in the menu.
  - Eight panels no longer squeeze their help into a thin column.
  - An empty Access map says where to start.
  - The wizard review counts every row it stages.
- **First deployment into an empty tenant** no longer looks hung while the database server does not exist yet.

## v2.4.419 — an environment with a private registry can update itself

**Nightly updates now build on your private build pool.** If your container registry has public access turned off,
the registry refuses Azure's shared build machines, and only a build pool inside your own network can build the new
image. The deployment has always recorded that pool, but the nightly updater never used it, so every nightly build
failed after a few seconds and the environment stayed on its old version. The updater now builds on the pool.
**Upgrade note:** an environment still running an older updater cannot use this until it has been updated once. That
first update has to be built on the pool by hand; after that it updates itself.

## v2.4.418 — selecting a row no longer buries the grid

**The "which one do I want?" table fits again.** Selecting a row in **All records** opens a bar with the four actions
(stop managing, remove, revoke, delete) and a short table explaining each. On most screens the table's main
column was squeezed to two or three words a line, so the table became very tall. The bar stays at the top of the
page, so that tall table covered the rows you had just selected. The table now uses the full width and stays a few
lines tall.

## v2.4.417 — the Access map is back

**The Access map is visible again.** With something selected, the map's toolbar carries four large Add and Remove
buttons. Everything was forced onto one row, so the help text was squeezed into a narrow, very tall column. That
pushed the map itself out of view at most window widths. The toolbar now wraps, the help text has its own line
under the buttons, button labels stay on one line, and the map always keeps room to show.

## v2.4.416 — a Temporary Access Pass is sent once, and again only when you ask

**No more daily TAP mails.** Since v2.4.391, when an admin's Temporary Access Pass expired before they had set up
a sign-in method of their own, the engine deleted the pass, created a new one and mailed it. Passes expire daily, so
an admin who had not signed in yet was sent a new TAP every day. The engine now issues each admin **one** pass. When
it expires, nothing happens automatically. To send a new one, click **Reset TAP** for that admin in the Manager.

## v2.4.415 — a disabled button that says why, and an approval you can actually check

**A greyed-out button now tells you why it is greyed out.** *Commit selected* on the change queue is off when
nothing on the list is waiting for you — everything shown is already applied or saved. That was explained, but in
a paragraph above the table, which is not where you are looking when the thing you clicked did nothing. The
reason is now on the button itself.

**"Already authorised" now says it needs nothing from you.** The panel listing the changes your managed tenants
will receive read like something waiting for approval. It is the opposite — those are done, they travel on the
next publish, and the only action is to cancel one if it was a mistake. It says so, and says explicitly that
*Commit selected* does not apply to it.

**An approval request now carries what it authorises — from every screen that raises one.** A request used to
be able to say only *what kind* of change and *which entity*, so the approver saw "this request does not list
its items" and was told, correctly, not to approve it. Requests raised from a refused **Review & Save** now list
the staged changes in plain words (*stop managing… / REMOVE the access… / DELETE the group… / add… / change…*,
with the fields that differ), and the manual **Raise a request** form now requires the same list — pre-filled
from your staged changes when it can be. An approver cannot consent to a target name.

**How to copy settings between tenants is now in the product.** The script that exports a setting from one
tenant and imports it into another shipped in the previous release, and nothing on any screen mentioned it. The
command is now on the **Naming conventions** card, together with the two things that make it safe to run: it is
a dry run unless you ask it to apply, and it refuses the settings that name the tenant they came from.

## v2.4.414 — delete, remove, revoke and stop managing: four words, defined once, and two of them now have a button

**🔴 You can take a delegation away.** A delegation row now has a **⊖** that removes the access it grants: the
engine takes that exact assignment away on its next run and then clears the row. Until now there was no control
for this anywhere — the ✕ only stopped managing the row, and Maintenance & Revoke acts on the live assignment
and leaves the delegation alone. Reported plainly: *"how can i remove the delegation - is that only done in the
revoke or how ?"* … *"nobody knows how to do that"*.

**🔴 Revoking alone does not make access stay away — and now the product says so.** A revoke acts on the live
assignment only; the delegation that granted it is untouched, so if it still says *Assign* the engine creates
the access again on its next run. The revoke screen now states this and points at the ⊖.

**🔴 Removing a link on the Access map removes the access.**
The map stages the act that removes the access,
so the engine takes the access away on its next run, and
draws the link struck through
with a one-click undo.

**The four words are defined once, and shown where you choose.** *Stop managing* (the row leaves, access stays),
*Remove* (the access goes), *Revoke* (the live assignment goes now, but comes back unless you also Remove), and
*Delete* (the group itself goes). Every list that offers them renders the same table, and every confirmation
repeats it, so the four can no longer be read as the same thing.

### Also in this release — "delete the group" now exists, and says what it does

**🔴 You can delete a group from the Manager.** Every group-definition row gains a bin (🗑) that deletes the
group in your directory: the directory roles it holds are removed, every member is taken out, and the group
object is deleted. It is **refused** while any delegation row or any live assignment still gives somebody
access through it — the refusal names them and offers to take you there — and the dialog tells you whether
automatic group deletion is switched on in your environment, so you are never told something was deleted when
it was not. Nothing happens until you commit.

The product has always had this act; it was driven by a `Lifecycle` flag on the definition row, and that column
was not on any grid — so it could not be set, seen or cleared from any screen. It is now on all of them.

**"Stop managing 1 row(s)" is gone, and with it the confusion.** Reported plainly: *"if i want to delete this
group, what to choose and what is the diff between delete and stop managing 1 row. noboddy understands what stop
managing 1 row means"*. Two different acts were wearing each other's words — the ✕ asked *Delete "X"?* while
deleting nothing, and the bulk button used an internal term. Now:

- **✕ / the button above the list** — *take the row out of PIM*. The group stays, everyone keeps the access they
  have, the product stops managing it. Its confirmation says exactly that, and points at the bin.
- **🗑 on the row** — *delete the group*. Cannot be undone.

A line above the list answers the question directly: which one do I want, and what survives each.

### Also in this release — two fixes that only showed up on one of the two supported PowerShell hosts

**The drift report's exclusion of our own SQL administrators group was host-dependent.** v2.4.412 leaves that
group — the one the deployment creates and the product's own identities belong to — out of the drift report,
because it is not something you can ever "fix". That worked on PowerShell 7, which is what a deployment runs, so
no report you have seen was affected; on Windows PowerShell 5.1, which this product also supports, the exclusion
did nothing at all and the group came back as drift. The same slip skipped the exclusion for any area whose
*only* drift item was that group.

**A misspelt administrator name lost its "did you mean" list**, on that same host. When exactly one close match
existed — one character wrong in a name, which is the common case — the suggestion list was dropped and the
message fell back to "add it, or delete this row". Four checks were affected, including the one that reports a
delegation naming an administrator nobody defines.

**Both had the same cause**, and it is now written down where the next reader will see it: on Windows
PowerShell 5.1 a one-element result collapses to a single object with no count, so "is there anything here?"
answered *no* for exactly one item. Both are now counted the way that works on both hosts, and the tests that
cover them run on both hosts.

**Test suite.** A batch of checks had drifted into asserting things that were deliberately changed — an old
ring order, wording this release series replaced at your request, a character budget a growing page outgrew —
and one of them named a function that does not exist. They now assert the current behaviour, so a real
regression is visible again instead of being lost among known reds.

## v2.4.413 — the administrator job runs again, and replicated administrators stop being reported as orphans

**🔴 Fixes a crash that stopped administrators being created on a managed tenant.** The change in v2.4.412 that
lets the engine read the accounts its own records name contained a PowerShell construct that throws the moment it
runs (`Argument types do not match`). The effect on a managed tenant: the administrator job failed immediately,
every run; the nine administrators sent by the provider were never created; and the access-pass job then failed
nine times with *"user not found"*, which looked like a separate problem and was not. Upgrade if you are on
v2.4.412 — the failure is silent apart from the failed job.

**Why it got past the tests, and what now stops it.** This solution already has a scanner for exactly this
construct, because it has caused three production failures before. It was not run before v2.4.412 shipped. Nothing
about the scanner changed; the release checks now include it.

**🔴 Administrators sent by your provider are recognised everywhere, not just by the engine.** On a managed tenant
the administrators your provider governs are held separately from the tenant's own — they are read-only there. The
**Pending changes** screen only looked at the tenant's own list, so every delegation that named a sent
administrator was reported as an error pointing at a missing account: eleven of them on one live tenant, all false,
each offering to either delete the delegation your provider sent or to create a local duplicate of an account your
provider owns. Both would have made things worse. Sent administrators now count as defined, while a delegation that
names an account nobody defines is still reported exactly as before.

**A tenant's administrator naming now comes from the tenant's own settings.** It was additionally passed in at
deployment time, so the two copies could disagree with nothing to reconcile them — which is how the v2.4.412
problem arose in the first place. The tenant's own setting now wins, a deployment-time value is used only if the
tenant has none, and a disagreement is written to the job log naming both values.

## v2.4.412 — a name never decides who gets replicated

**🔴 Admins are no longer withheld because their names look different.** A managed tenant's admin naming prefixes
are a *local* setting: they tell that tenant's engine which accounts in its directory are admin accounts. They were
also being used to decide **which administrators your provider is allowed to send you** — so on one live pair a
deployment string (`Admin-,admin-`) silently dropped nine published accounts, and the run reported success. That is
fixed: every admin the master publishes is sent, and a naming mismatch is **reported**, never acted on.

**The reason it existed is fixed properly.** The guard was protecting against a real failure: an account whose name
the tenant's engine cannot match is never in its live set, so it looks missing, gets recreated every run, and ends
up unmanaged. The engine now **reads the accounts its own records name**, whatever they are called — so a centrally
sent administrator is seen, managed and reconciled like any other, and nothing is recreated in a loop.

**The pull's own explanation is kept.** How many administrators were sent, what was excluded by policy or ring, how
many groups will be created — that sentence existed only in a container log that is gone minutes later. It is now
stored with the run, so **Job schedule** shows it.

**New: copy a setting from one tenant to another.** `tools/setup/Copy-PimSettings.ps1` exports a named setting
(naming conventions, a schedule) and imports it into another tenant, with a backup of the target's current value
taken first and a read-back afterwards. It **refuses** the settings that name the tenant they came from — who may
use the Manager, trust pins, store pointers — because copying those points one tenant at another's identities.

## v2.4.411 — you can see what you are approving, and a managed tenant can see what came from you

**An approval says what it authorises.** A revoke batch used to reach the approver as a label and a justification —
nothing about the assignments it covered. The request now carries **one readable line per assignment**, and the card
lists them. Raise it straight from the revoke screen and it is filled in for you. A request that carries no items
says so plainly and tells the approver not to approve what they cannot see.

**On a managed tenant you can tell your provider's rows from your own.** Every record type that can be replicated
now shows a **Source** column — *from the MSP master* or *local* — with the counts in the header line. Nothing is
editable there that was not before; it simply answers "where did this come from?", which the hidden replication
columns used to make impossible.

**Fixing a validation error updates the status immediately.** Every fix button — and *Fix all auto-fixable errors* —
re-takes the report against what your staged changes would produce, so the error count and the Save gate follow the
fix. You no longer have to switch Block-Save off to commit.

**Replication wording no longer offers a value that is not in the picker**, and only a row that really replicates
needs a ring: a row that is merely carried along as a dependency does not, and is no longer flagged.

## v2.4.410 — an admin can follow a delegation, bulk replication/ring, and several dead ends opened up

**🔴 A delegation marked "Replicate to managed tenants" no longer goes nowhere.** If the person it names was a
master-only admin, the delegation was dropped on the way out — silently. An admin account can now be set to
**"Only where a delegation needs this admin"**: the account is created in a managed tenant exactly where a
replicated delegation names it, and nowhere else. A delegation whose admin is still master-only is now **listed
as not published, with the fix in the sentence**, instead of disappearing.

**A row that replicates must name its ring.** Replicate = *yes* with an empty Ring reached nobody while looking
finished. Saving such a row is now refused, and the bulk control counts how many of your selected rows would hit
it.

**Set replication and ring on many rows at once.** Tick the rows in **All records** and use **Set replication
to…** and **Move to ring…** in the selection bar. The ring bulk action used to exist only for admin accounts.

**Cloning a row no longer breaks the next commit.** A clone copied the group tag, and the store keeps one row per
tag — so the commit was refused, for every staged change at once, long after the click. A clone now gets its own
tag. And if you already have duplicates, the refusal lists them, offers **Show me these rows**, and can **give
each row its own key** in one click.

**"Remove this assignment" now updates the status immediately.** The validation report is re-taken against what
your staged changes would produce, so the error count and the Save gate stop showing errors you have already
fixed — you no longer have to switch Block-Save off to commit.

**An Azure role assignment that is already gone is not a failure.** Re-running a cleanup (or removing something
in the portal first) reported *RoleAssignmentNotFound* as a failed action; it now reads as done.

**A job no longer fails because something it needs is created moments later.** A membership whose group is
created by the *same* cycle reported *"The group this item needs does not exist yet"* as a **failed job**, and
alerted on it every cycle. Such items are now reported as **waiting** — the run stays green and says how many
are waiting and why. A real failure beside them still fails the run, and an item still waiting hours later
becomes a failure again, because then what it waits for is not coming.

**Smaller things you asked about:** the Access map's **+ / −** signs are legible on the coloured buttons; the map
bar tells you where a group is **renamed or deleted**; an empty *Remove* list says *why* it is empty; **Commit
selected** says why it is greyed out; **Backups / Undo** scrolls itself into view; the **msp-pull** job row
explains that the definitions pull runs elsewhere and links to **Job schedule**; and a triggered engine run no
longer stretches the history table with its whole scope list.

## v2.4.409 — giving and removing are two different buttons, in two different colours

**Giving access and taking it away are no longer the same control.** 2.4.408 let you remove a delegation on the
Access map by clicking a link that already existed — but through the *same* button and the *same* list as giving,
so you could not tell, before clicking, which of the two you were about to do. Each direction now has its own
button: **➕ Give access / Add people / Add permissions** in blue, and **➖ Remove access / Remove people /
Remove permissions** in red. The list each one opens shows only that direction's candidates — giving lists what
the thing does **not** have yet, removing lists only what it **is linked to today** — so a click can never do the
opposite of the button you pressed.

**You can see which is which.** A staged addition is amber and says **"staged add"**; a staged removal is red,
struck through, and says **"staged remove"**. While a removal session is open, the highlighted column, the list
and the bar are red rather than blue. (Ctrl+click and drag still work on an existing link and still ask you to
confirm by name.)

**The selection bar no longer hides at the bottom of the page.** The bar that says what you have selected and
carries these buttons now sticks to the bottom of the screen, tinted and outlined — blue while giving, red while
removing — instead of sitting off-screen below a full-height board.

**"Open PIM-Definitions-Services in Advanced View" now reads "Open Service groups in All records"** — the record
type in the words the rest of the tool uses, and the page under the name it actually has.

## v2.4.408 — sign-in fixed for names with spaces or accents, and you can remove a delegation where you can see it

**🔴 Upgrade note — some administrators could not sign in at all.** If a person's display name contains a space or a
non-English letter, the sign-in was rejected and the browser showed
*"no authenticated principal — this app must be reached through its authentication edge"*. The authentication was
working; the check that compares the two identity headers compared an encoded value with a decoded one and concluded
they were different people. Nothing to change in your tenant — install this version and the sign-in works.

**Remove a delegation on the Access map.** You could map people to groups and groups to permissions there, but not take
one away — the board pointed you at *Review current delegations*, which lists the access that is **live in the tenant**
and never held these rows. Now the same gesture works in both directions: Ctrl+click an existing link, drop on it, or
click an **already linked** entry in the list, confirm by name, and the removal is staged — drawn red and struck through
— until you commit it on **Review & Save**. Click it again to take it back.

**"Cannot be deleted" now names what is in the way, and takes you there.** Deleting a group that is still used said
only *"PIM-Assignments-Groups: 1"*. It now lists each delegation in words — who is in the group, which permissions it
gets, which Entra role it holds — says these are delegation rows rather than live assignments, and offers to open
exactly those rows, filtered, so you can remove them first.

**Searching *Review current delegations* now understands group tags**, not only the display name the live assignment
carries, so a search by tag stops coming back empty. And when nothing matches, the page explains the difference between
a live assignment and a delegation instead of a bare "no rows", and offers to look for the same text on the Access map.

**The audit trail stops saying "(none)".** A sign-in has nothing before it, so every field read
*"role: (none) → SuperAdmin; mode: (none) → hosted"*. A login is now one sentence — *signed in as SuperAdmin (hosted
Manager, role from sql ManagerAccess)* — and any other event that records a state simply states it.

**PIM's own SQL admin group is no longer reported as drift.** `grp-pim-sql-admins` is created by the deployment and
holds the identities the solution runs as, so it appeared as an extra object that could never be resolved. It is left
out of the counts, and the page says how many items were left out and which object they were.

## v2.4.407 — both schedules on one page, Run now on every managed tenant

**You have two schedules, and now you can see both.** The **definitions pull** (how often a managed tenant fetches
the configuration from the master) has always been editable on the Job schedule page. The **software update** — which
builds and rolls the new version — is a separate, daily schedule that belongs to the deployment, and it was not shown
anywhere. It is now listed beside the pull, with its cron, its ring and where it is changed. It stays read-only here,
because it is set with the job, not on this page.

**Run pull now works on every managed tenant.** It only appeared on locally-hosted managed tenants; a centrally-hosted
one had no pull row at all — no cadence, no button — and the request was refused. Both kinds are managed tenants and
both now show it. A tenant whose type was never recorded is recognised from the fact that it pulls.

**"(blank)" in the replication column now reads "No replication to managed tenants (default)"**, which is what blank
has always meant. Nothing was rewritten in your data: the value stays empty, the label says what it does.

## v2.4.406 — revoking and renaming now reach the managed tenants

Removing a row that is replicated to your managed tenants asks one question: **also remove it in the tenants that
already have it?** Say yes and each tenant removes it on its next pull — no approval in 25 places, because the
decision was made once, here. Say no and it simply stops being published: the tenants keep what they have and report
it, as before.

**Renaming a group tells them too.** A rename used to arrive as a *new* group, with the old one left behind. The
tenants now rename the group they already have. A rename onto a name a tenant already uses is refused rather than
merging two groups.

**You can see and undo it.** Every authorised removal or rename is listed on **Pending changes** — what, where, and
who decided it — with an ✕ to cancel it before it is published.

Everything else is unchanged: a tenant still never removes something merely because it stopped arriving, and a
configuration published with no such authorisations is byte-for-byte what it was before.

## v2.4.405 — groundwork for revoking and renaming across managed tenants

A managed tenant deliberately does **not** remove something just because it stopped arriving — it reports it and waits,
because "it was revoked" and "the publish failed" look the same from there. That means a revoke you make centrally
cannot reach the managed tenants by simply disappearing, and a rename sent as a new name arrives as a **second** group
rather than a renamed one.

This release adds the missing piece: the master can state, inside the signed configuration it publishes, exactly which
removals and renames it authorised. A managed tenant then removes precisely those and nothing else, and applies a
rename to the group it already has instead of creating another one. A rename onto a name the tenant already uses is
refused rather than merging two groups.

**Nothing changes yet:** the capability is in place and fully tested, but it is not switched on — publishing,
pulling and the "also remove in the managed tenants?" prompt are wired in the next release. A configuration published
today is byte-for-byte what it was before.

## v2.4.404 — a group that is still in use cannot be deleted

Deleting a group is now **refused** while anything in PIM still uses it, instead of offering to delete those rows with
it. You are told how many rows use it and of which kind, and to remove them first — emptying a group decides somebody's
access, so it is done deliberately, on those rows. Both what you have configured and the live PIM assignments in the
tenant are checked, and the confirmation tells you whether that live check could run.

## v2.4.403 — rename a group, delete one safely, and a replication choice with two answers

**Rename a group or an AU from All records.** The rename action changes the name, the description **and the tag** —
and because the tag is what every other row uses to address the group, every one of those rows is updated in the same
change: memberships, group nesting, Entra role bindings, AU-scoped bindings, Azure and workload rows. A tag that
another group already uses is refused, and so is an empty one. Nothing is written until you commit.

**Deleting a group now tells you what else goes.** Removing a group used to leave the rows that pointed at it behind,
addressing something that no longer exists. You are now told exactly what uses it — "used by 3 other row(s):
memberships 1, nesting 1, role bindings 1" — and can remove them together, or cancel and change nothing.

**The replication choice is two answers, not three.** *Follow* is gone. It meant the same as *No replication*: a row
that something replicated depends on is sent either way, automatically. The choice is now **Replicate to managed
tenants** or **No replication — master tenant only**, blank meaning no replication. Nothing about what is actually
sent has changed.

**Pulling from the master more often** is a setting, not a new feature: on a managed tenant, Job schedule → the pull
job → set the interval (minimum 5 minutes, 30 for a half-hourly pull). It was already there, defaulting to daily.

## v2.4.402 — new Entra roles are reported, not queued

Discovering a new built-in Entra role used to add an entry to the change queue. Nothing in the product ever used those
entries, so they were work for you and nothing else. A newly-appeared role is now simply **reported** — it is written
to the audit trail and included in the discovery notice mail — and every role that no permission group grants is
already listed as a **Gap** on **Coverage & gaps**, with a proposal for how to cover it. That is where to look.

Because of that, **Entra role** is no longer listed under the auto-create policy on the Discovery page: auto-create
means "stage a delegation group for a newly-found resource", and nobody creates a role Microsoft ships. The page now
says where new roles show up instead.

## v2.4.401 — undo a link, a faster Pending changes page, and discovery obeys its own policy

**Undo a link you did not mean.** Ctrl+click a staged link again to take it back, drop on it again, or press the **×**
that appears on a box you have staged to the selected one. A link that is already committed is refused with the
reason — removing that one is a revoke, not an undo. The pick list marks a staged entry *staged — click to undo*.

**The same link cannot be staged twice.** The check now reads what is actually staged rather than what the board
happens to show, so repeating a click can never produce two identical rows. Repeated messages no longer stack up
either — you get one.

**Pending changes loads faster.** The page read every queue entry, including discarded history, and each entry
carries the full detail of the change it made. Discarded entries are now fetched only when you tick *Show discarded*,
and the counts still cover everything, so the page still tells you how many are hidden. Failed entries are never
hidden.

**Queue entries say what they are.** A row discovered in your tenant used to read *"Add PIM-Catalog-ServiceRoles row
entra|124577f8-…"*. It now reads *"Catalogue the Entra ID role 'Attribute Assignment Administrator' — found in the
tenant and not yet in PIM's catalogue (cataloguing it grants nobody access)"*. The technical key is still shown
underneath for support.

**Discovery honours the policy you set.** With *Entra role* set to **flag — log it, do nothing**, role discovery was
still queueing every role it found (on a tenant with no baseline, that is all of them). It now reports what it found
and queues nothing, and the job says which policy it used — so "nothing queued" is never confused with "nothing
found". Choosing *pending* or *auto* also works properly now: the engine reads the saved policy, which it previously
never loaded.

## v2.4.400 — the groups you can link to stay on screen when you select someone

Selecting a person or a group collapses the Access map to that item's path — which also removed every box you might
want to link it to, so there was nothing to Ctrl+click or drag onto. Boxes you can link the selection to now stay
where they are, drawn faded and dashed, and light up as you point at them. The path you selected is still the thing
that stands out.

## v2.4.399 — a link made by dragging now shows up like every other one

Dropping one box on another did add the link, but the board did not redraw — so the dashed line and the amber
**staged** marking did not appear, and the only way to see the change was to open Review & Save. Linking by dragging
now leaves exactly the same visible trace as Ctrl+click: both boxes marked, the line drawn, and a line of text saying
what was staged and where to commit it. The marking stays while you look at other parts of the map.

## v2.4.398 — the lines on the Access map point at the right boxes again

Selecting a person or a group drew the connecting lines before the detail bar at the bottom had finished re-drawing.
That bar changes height with what you select, and the recent linking work made it taller — so the board shifted under
lines that had already been drawn, and they appeared to connect the wrong rows. The lines are now drawn again once the
bar is in place, and redrawn whenever it changes height (opening the pick list, a staged note appearing).

## v2.4.397 — you can see which boxes have an uncommitted link

On the Access map, both ends of a link you have added but not yet committed are now marked in amber, with the word
**staged** on the box — the same amber as the dashed line between them. It tells you what you have changed in this
session at a glance, even when the other end of the line is scrolled away. The mark disappears by itself once you
commit on **Review & Save**.

## v2.4.396 — link by Ctrl+click or by dragging, and the buttons are where the other buttons are

**Ctrl+click.** Select the source — a person, or a group — then hold **Ctrl** (⌘ on a Mac) and click each target: the
groups that person should be in, or the permissions that group should have. Each click adds one link and says so, and
your selection stays put so you can keep clicking. A plain click still only selects, so nothing is linked by accident.

**Drag and drop.** Drag a box onto another box. Only the boxes that can accept it light up, so you cannot drop a
person onto a permission by mistake.

**The buttons moved to where you look for them.** *Give access*, *Add people*, *Add permissions* and *Give to a group*
now sit in the toolbar next to Risk overlay and Export CSV, named for whatever you have selected, and they lead the
detail bar instead of trailing it. They open the searchable list, which now scrolls into view when it opens.

However you do it — Ctrl+click, drag, the list, or clicking the highlighted column — it is the same change: a staged
link, shown as a dashed line, committed on **Review & Save**.

## v2.4.395 — pick what to link from a searchable list

**A list to pick from.** When you start a link on the Access map, the candidates now appear as a list under the board:
type to filter by name or tag, click an entry to add it, keep clicking to add more, then press Done. Clicking the
highlighted boxes on the board still works — it is the same list, shown two ways.

**You can see what is already linked.** Candidates the selected item already has are listed and marked *already
linked* rather than hidden, so a group that looks missing really is missing.

**Nothing is written by the board.** A pick becomes a pending change — the Pending changes badge updates and the new
link is drawn as a dashed line — and **Review & Save** is where it is committed. The commit is backed up first and
applied in one transaction, and the engine then applies it in your tenant on its next run, which the commit starts
straight away.

## v2.4.394 — map people into groups, and groups into permissions, straight from the Access map

**The Access map now maps.** It showed who can reach what; it could not connect anything. Select a person and choose
**+ Assign to a direct group** to put them into a job role, department, organisation or project group. Select one of
those groups and choose **+ Add people**, or **+ Add permissions** to give the group a permission group's permissions.
Select a permission group and choose **+ Give this to a direct group**. Either end of a link works, so you can start
from the person, the group or the permission — whichever you are looking at.

The column you can pick from lights up, and each click adds one change, shown at once as a dashed line on the board.
Nothing reaches your tenant until you commit on **Review & Save**, exactly as with every other change. Permissions that
carry a directory role are added as eligible, because Entra does not allow them any other way; everything else is added
as active.

**Nothing is removed from this board.** The map only adds, so it stays safe to hand to a reviewer. Removing access is
still done on Maintenance & Revoke. Adding a link needs the Admin role; a Reader is not offered the buttons.

**A directly assigned role keeps its identity.** "Who gets which role directly" rows are now identified by person, role
and assignment type, so saving that table can no longer drop them.

## v2.4.393 — settings apply at once, copy settings between environments, sort and filter the grid

**A saved setting takes effect straight away.** Switching a feature off in Settings, such as the second-approver policy,
used to take effect only after the Manager restarted. It now applies the moment you save.

**Copy settings to another environment.** Settings › Copy settings exports the sections you pick (naming, filters,
alerting, features, policy and mail templates, job schedule and more) to a file. On another environment, importing the
file shows every setting as current → new, and only the settings you tick are written. Who may use the Manager,
approvers, break-glass accounts, the licence, deployment rings and the admin account domain are never copied.

**Sort, filter and resize in the grid.** Click a column header to sort, type in the filter box to show only matching
rows, and drag a column's right edge to change its width. The list of record types shows how many changes are pending
instead of "mod".

**One way to name an admin in "Who gets which group".** Admins are stored by their UPN. Names written without a domain
are converted the next time you commit that table. Memberships replicated from an MSP master keep the plain name, because
each managed tenant adds its own domain.

**"PIM policy" in the wizards.** The policy fields are labelled "PIM policy" instead of "Group policy", so they are not
confused with Windows Group Policy.

## v2.4.392 — jobs heal themselves, commits no longer fail after a template import, fewer false policy holds

**Jobs show their real state.** A job is failing only while its latest run failed. The next run that doesn't fail clears
it by itself, so there is nothing to acknowledge and the Ack button is gone. The Jobs page, the Overview tile, Engine logs
& errors and the menu count now always agree. An earlier failure that a later run cleared is marked "healed".

**Commit all works after a template import.** Two causes of failed commits are fixed. Pressing Commit all twice could run
two commits at once, and the second one tried to empty a record type. Commit now runs once, and the server refuses a
request that carries no rows. Importing a pack could also add a second row for a group that already had one. The import
now skips rows whose group already has a row and tells you which ones it skipped.

**Fewer policy approvals.** A policy nobody has ever changed, such as the policy of a group you just created, gets its
template the first time without counting toward the approval limits. Policies someone has set are still held for approval
as before.

**Defender roles stop showing as changed on every run.** A permission that a wildcard in the same role already grants no
longer counts as a difference.

**Temporary Access Pass lifetime.** When no lifetime is set, a TAP lasts 8 hours (not 48, as v2.4.391 said), and never
longer than the tenant allows.

**Clearer messages.** A TAP that cannot be delivered is explained in one sentence with one fix. A held run lists three
items and a count instead of every item. A policy change Microsoft Graph refuses shows the request ID, the rule the engine
sent and the rule as it is set now.

**Smaller fixes.** Settings › Permission template packs has an **Import…** button. A feature that is off no longer looks
locked, and ticking it says it will be enabled when you save. The Managed tenants tab is on by default on an MSP master.
The naming settings no longer show duplicated headings.

## v2.4.391 — 48-hour TAP, TAP and Revoke for central admins on a slave, and errors you can see

**Longer Temporary Access Pass.** When no lifetime is set on the admin, a TAP now lasts 48 hours instead of 4, which
is enough time to sign in and set up many tenants. The TAP can never last longer than the tenant's own TAP policy
allows. **Upgrade note:** Entra's default TAP policy maximum is 8 hours. Raise it in Entra › Authentication methods ›
Temporary Access Pass if you want the full 48 hours.

**A TAP keeps coming until the admin has signed in.** A new TAP is issued until the admin has registered a sign-in
method of their own, such as a passkey, Microsoft Authenticator or Windows Hello.

**Central admins on a slave.** A central admin replicated to a slave is a separate account in that tenant. Reset TAP,
Revoke sessions and Access now work for it there.

**Mail from slaves.** When an admin account is created or replicated and nobody else is set to receive its mail, the
mail goes to the tenant's alert recipients (Home › Alerting).

**Department owners show at once.** An owner saved on the Departments page now shows on Admin accounts straight away.

**Create an admin account from the Create access page.** The page now has a card that opens the same wizard as
**+ New admin**. The card next to it gives an existing admin access.

**Errors you can see.** The Engine logs & errors menu item shows a red count of failed runs nobody has acknowledged.
Failed runs are listed first, and the page never shows "Nothing is failing" while a run has failed. The Jobs page lists
failing jobs first, and an approved policy hold no longer shows as a blocker.

**Policy errors you can act on.** When Microsoft Graph rejects a policy rule with only "The policy rule is invalid", the
run log now also shows the rule the engine sent, the rule as it is set now, and Graph's request ID. The difference
between the two rules is the value Graph refused.

## v2.4.390 — approve all held policy changes in one go, and the approval sticks

**Approve all.** The Approvals page now shows every policy change the engine is holding — PIM for Groups, Entra
roles and Azure roles — with one summary and one **Approve all** button. After you approve, the policy jobs start
straight away.

**An approval sticks.** An approval used to cover only the exact change set you saw, so a single new group created
before the next run made it void, and the change was held again. Now an approval also covers later runs, as long as
they don't weaken anything you haven't approved. A weakening you haven't seen, such as loosening a policy someone set
by hand, is still held for you.

**Clearer screens.** An approved change shows as "approved — applies next run" on the Jobs page instead of as a
blocker. Each weakening policy is listed with its change, the WhatIf lists the affected policies one per line in
readable form, and the confirmation says in plain words what happens next.

**Admin names are checked without regard to case.** `adm-e-abcd-t0-c` now matches a convention written as
`…-T0-…`. The warning shows the name the convention expects for that row.

## v2.4.389 — one mail per held policy change, and approve it from the Approvals page

**One mail per hold, not one per run.** When a run would change more policies than it may change at once, it holds
the change and asks for approval. It used to mail on every run, and each mail named a change set that was already
out of date by the next run. Now a hold is mailed once. It is mailed again only if it starts weakening more
policies, or once a day while it still stands.

**Approve it where you read it.** The mail now points to **Reviews & controls › Approvals**, which always shows the
change set that is held now. **Approve this change set** sits at the top of the hold. Each affected policy is listed
once, in its WhatIf group; the technical rule list is folded away.

**Less text on the Policy templates page.** One line of introduction, a folded *How templates work*, and one card for
the default template per kind.

## v2.4.388 — one ring order everywhere (0 dev, 1 test, 2 broad), and tags live on the ring

**The rings now run the way you expect.** Replication rings used to run the opposite way from the software update
rings, where ring 0 already goes first. Both now use one order: **0 = dev, 1 = test, 2 = broad**. A new administrator
starts on ring 0 and reaches only the dev tenants. Promote them to ring 1 to add the test tenants, and to ring 2 to
reach every tenant. Template roll-out waves use the same order. Nothing changes for what you already have: every
stored ring is converted once on upgrade, so each administrator, group and tenant keeps reaching exactly what it
reached before.

**Tags belong to the deployment ring, not the administrator.** The Managed tenant registry page has a new
**Deployment rings** card. Name each ring there, and narrow a ring with a tag rule if you need to — for example
*test = only the tenants tagged `wave:pilot`*. The card shows which tenants are on each ring and whether they match
the rule. The tag boxes are gone from the new-admin wizard, the admin editor and the Replication section of every
wizard. They keep only Replicate and Ring. A tag already set on an administrator is kept, still applied, and shown so
you can move it to the ring.

**Managed tenants on an older version keep working.** A tenant that reads a set published before this version, or
whose pull job was set up before it, converts the old ring numbers itself.

## v2.4.387 — policy templates: every setting on show, editable with dropdowns

**See each setting.** Opening a policy template shows every setting it makes, one per line with its value, for the
policy and — on a group template — the owner's policy. Settings that cannot be changed here (approval, and anything
asked when an administrator assigns access) are shown too, with the reason.

**Edit with dropdowns.** A SuperAdmin presses *Edit* on a template and changes how long an activation, an eligible or an
active assignment may last, whether an assignment must end, what an activation asks for (MFA, a justification, a
ticket number) and who is notified by default. Only what you change is saved. Saving changes the template, not the
policies: the engine plans the change, and a change to many policies waits for your approval with its WhatIf.

**See exactly where a template is used.** *Used by* now lists every delegation — the ones that name the template and
the ones that get it as the default — and leads with the total. Templates are listed by kind, standard before
approval-required.

**Every admin has a UPN, and an import never removes a super admin.** An admin row without a user principal name is no
longer accepted: the import fills it in from the tenant's domain (or refuses without one), the Manager flags any that are
already stored instead of hiding them, and an import can never overwrite or remove the Manager's super admins or the
break-glass accounts.

## v2.4.386 — held policy changes on the Approvals page, and every group name follows your pattern

**Approvals are where you look for them.** A policy change that is held for approval is now listed at the top of
*Reviews & controls › Approvals*, with the change setting by setting and the Approve button — as well as under
*Jobs › Engine logs & errors*.

**Clones and re-added definitions follow your naming.** Cloning a group names the clone by your current group
pattern, filled with the source group's department and tier, instead of editing the source group's name. The
*Re-add definition* fix suggests the name your pattern gives.

**Groups scoped to an administrative unit follow their own pattern.** Once you change the administrative-unit group
pattern from its default, a permission group granted inside an administrative unit is named by it, with
`{AdminUnit}` and the group's role part. With the default pattern, nothing changes.

## v2.4.385 — names follow your naming conventions, and a held policy change shows exactly what it would do

**Group names use every variable in your pattern.** A group pattern such as
`grp-e-PIM_{Department}_{Role}-T{Tier}{Platform}` used to keep only the role part: the tier, the department and
the environment suffix were dropped, and an empty department left a double underscore behind. Every variable is
now filled from what the wizard knows, and one you leave empty disappears cleanly with its separator. Patterns
that only use the role part give exactly the names they gave before, and existing groups keep their names.

**The values that were built in are now settings.** The tag prefix and administrative unit of each group type,
the administrative units of permission groups, the service names at the start of a permission-group tag and the
name of an administrative unit the wizard creates are all in *Settings › Naming › Group naming values*, with
the old values as defaults. Permission groups follow your permission-group pattern once you change it from the
default. New variables: `{GroupTypePrefix}`, `{ShortName}`, `{Service}`, `{Name}`, `{Domain}`, and for admin
accounts `{Company}` (for example `KONS-{Company}-{Initial}-T{Tier}-c` for consultants), `{Tier}` and `{Level}`.

**Variables work inside a prefix or suffix,** such as an admin-type prefix `adm-{TenantCommonName}-`. Before,
the same setting could produce different names from one run to the next.

**The naming page is easier to use.** Wider fields, the prefix card moved above the patterns, the default admin
type and environment are dropdowns, every setting explains what it does, and the suffix column says it is
`{Platform}`. The admin wizard offers your own admin types and environments and starts on your defaults, and it
uses your display-name suffix. A saved naming change reaches the wizards without reloading the page.

**A held policy change shows its impact before you approve it.** When a run would change more policies than the
safety limit allows, the approval panel now compares each policy's current settings with the new ones, setting by
setting (*"Activation: maximum duration 8 hours → 4 hours"*), marks each as tightening, loosening or neutral, and
groups policies that receive the same change.

**Clearer job results.** A held change is reported as *needs approval* with its approval command, even when
something else in the same run fails. A role name that does not exist in your tenant names the closest real role
and the row that uses it. *Run now* shows its result on the job you pressed.

**Readable alert mails.** The mail for a held policy change now says in one sentence what happened, lists the
policies grouped by the change they would get, shows each setting as current → new, and tells you how to approve
it. You get one mail per held change instead of two, and the approval command in it is no longer cut short.

**Fixes.** Saving the naming table no longer erases the admin word and tenant common name. An admin account with
a UPN suffix no longer gets the domain twice. The alerting page no longer says no sender is configured while
alerts are being delivered.

**Upgrade note.** If you saved *Settings › Naming conventions* on 2.4.382–2.4.384, check that your admin word
and tenant common name are still set.

## v2.4.384 — the records screens stop calling themselves files, and policy templates can be edited

**Your records are called what they are.** Every record type was still named after the file it used to
live in — `PIM-Assignments-Roles-AUs` and the like — and the screen even called the list a "file list".
They now read as what they hold: *Entra roles scoped to an administrative unit*, *Who gets which group*,
*Administrator accounts*. The underlying name is unchanged and is shown if you hover, so nothing you
have scripted or exported moves.

**There is an Edit button.** You could always change a value by clicking the cell, but nothing said so
and the only thing offered was a red Delete. Edit is now the main action and takes you straight to the
first field on the row.

**"Delete" said the wrong thing, so it no longer says it.** Removing a row never revoked anything: it
takes the entry out of the desired state, and the group and the access it grants carry on exactly as
before — just unmanaged. The button now says **Stop managing**, and the confirmation explains it and
points at the way to actually remove access.

**Searching explains itself.** The box above the record list filters the *list of record types*, not
what is inside them — so searching it for a person or a role found nothing, with no hint why. It now
matches the names you can see, and when nothing matches it says which search you want and takes you
there with your text.

**Policy templates can be changed.** The templates page was read-only, so the values customers most
often want to tune — how long an activation, an eligibility or an active assignment may last — could not
be changed here at all. Each template now has editable maximum durations. Approval and sign-in
requirements stay read-only by design: one of them, if set on the eligible path, causes your directory
to reject every eligibility this product creates. Changing a duration changes what the engine enforces,
so the page says so, and your next automatic update will ask you to confirm it before rolling.

**The template rollout page speaks plainly.** *Gap*, *OutOfRing* and *Drift (extra)* are now *Missing*,
*Not due yet* and *Extra*; *Entry key* is *Required permission*; the rollout column is *Wave*, so it no
longer collides with the update ring shown on the same screen; and "behind 8" reads as "8 newer versions
approved".

**Menu wording corrected.** One menu entry promised that nothing new is created on its page, while two
of that page's four cards create groups and administrators. It is now named for what it does.

## v2.4.383 — the admin-domain list actually lists, the unattended updater checks desired state, and two layout faults

**The admin account domain is a real list again.** On a tenant with many verified domains the picker
offered a single option whose name was every domain run together, and the page said it had found one
domain. The domain list is now normalised whatever shape it arrives in, and a name that could not be a
domain is discarded rather than offered.

**The unattended update refuses to change what the engine wants.** Updates that install themselves
overnight rebuild the product from the approved source and roll it. If that release changes the
activation-policy baseline, the engine starts applying the new policy to every managed scope within
minutes. The check runs where the
update actually happens: the update stops, reports exactly what would change, and names the setting an
operator sets on that environment to accept it. An update whose policy baseline is unchanged — the
normal case — is unaffected.

**Records tables show all their rows again.** A table with hundreds of rows was cut off at the height of
the window with no way to scroll. Every row was always loaded; the page simply clipped them.

**Admin accounts fits the screen it is on.** The table was pinned to a fixed width, so on a wide display
it sat in a narrow column — names, dates and buttons wrapping onto extra lines — with most of the screen
empty beside it.

## v2.4.382 — the engine never replaces one assignment type with the other, and never plans from an incomplete read

**A delegation may be both Eligible and Active, and PIM now leaves it that way.** Until this release, a
row asking for one assignment type while the other type was live was treated as a *replacement*: the
engine deleted the live assignment and created the other one. That is wrong — holding the same
delegation as Active in one place and Eligible in another is a normal, supported design, not a mistake
to be corrected. The engine now simply creates what a row asks for and leaves every other assignment
alone. **The only thing that removes an assignment is a row you marked for removal and committed.**

**No plan is ever made from a live read that did not finish.** Three places read the live state, and
each of them used to keep whatever it had managed to collect when a read failed part-way — then compare
it as though it were the whole tenant. An assignment that was simply missing from that short read looked
like something to change. All three now discard an incomplete read, say so, and leave the affected area
untouched for that run rather than acting on a half-picture.

**A removal you asked for is always carried out.** A pending removal whose target cannot be seen
on an incomplete read
is kept and retried.

**Upgrade note:** if any of your rows ask for an assignment type that is not live, the first run after
upgrading will CREATE it (and keep the existing one). Nothing is deleted. If you do not want both, mark
the one you want gone for removal and commit it.

**The "removal blocked" email is rewritten.** It now opens with the fact that nothing was changed, says
what the blocked items actually were, explains the per-run safety ceiling in plain words instead of
repeating an unexplained number, and ends with one instruction. It also renders in the right typeface —
the previous version fell back to a serif font in Outlook.

**Run log: a Copy button**, which copies the whole log including the part scrolled out of view and
confirms how many lines it took. **"Live tail"** now explains itself and is switched off, with the
reason shown, on a run that has already finished — previously it accepted the click and silently
un-ticked itself two seconds later.

**Naming is yours, and the product no longer guesses it.** Your naming conventions live in the database,
where you edit them — they are seeded once when a new environment's store is created and never overwritten
afterwards. If they are missing, the engine now **stops and says which setting is absent** instead of falling
back to built-in defaults: silently renaming the admin accounts and groups an environment already has is the
one mistake that cannot be undone. Nothing is read from a configuration file any more.

**Name your admin accounts whatever you call them.** The admin word is now a proper field in Settings →
Naming — `Admin`, `adm`, anything — and it is honoured everywhere, including the high-privilege pattern and,
importantly, the matching that decides which live accounts PIM manages. Previously a non-default word could
leave PIM unable to recognise its own admin accounts, which meant creating them again on every run.

**One naming template for every tenant.** A new `{TenantCommonName}` variable holds the short name of the
tenant (for example `CONTOSO` or `FABRIKAM`), so a single pattern serves every customer instead of the name being
written into the pattern itself. Leave it blank and it disappears cleanly — existing names are unchanged.
Both fields sit together in Settings → Naming with a live example, and every supported variable is listed,
with its meaning, in the click-to-insert legend beside the pattern fields.

**Clearer labels.** The AD OU placement fields are now "AD OU (Day2Day Admins)" and "AD OU (High Priv
Admins)", and the card says plainly that it is optional and only for tenants with on-premises Active
Directory.

**Pick the admin account domain from a list.** Settings → Admin account domain offers this tenant's
verified domains as a dropdown, and it now actually has something to offer. Two separate faults left it
empty: the domain list was read from a single place that needs a permission not every deployment has
been granted, and whatever was read could never be cached, so a later page load started from nothing. The domains are now also read from the tenant's organisation record, which needs only the
permission the page already uses, the cache works, and when there is still nothing to show the page says
**why** and offers a **Re-read**. The number of domains found is shown, so an empty list reads as a fault
to fix rather than "this tenant has one domain".

**Register your licence in the portal.** Settings → Licence now has **Register a licence**: pick the
issued file or paste its contents. Previously the only documented way was a command line that needs the
deployment's own database credentials, which most customers do not have. Your file is checked against our
signing certificate **before** anything is stored — a file that does not verify is refused, nothing is
written, and the page says so. The command line is still there for whoever prefers it, and the page now
explains that the application id and certificate it asks for are **your** deployment's, not ours.

**MSP Downlink cannot be switched on where it cannot work.** On a single-tenant deployment the feature
toggle was live, so the tab could be turned on with nothing behind it. It is now locked off there, with
the reason shown; the refusal is in the server, not only in the checkbox.

**The edition page no longer says enforcement is off.** It said every advanced feature was free because
enforcement was switched off. That stopped being true when Pro enforcement shipped: the Pro features
listed under Licence are checked against your installed licence. The text now says what actually happens.

**Licensing corrections.** Only a Pro licence unlocks Pro features; Pro means
Pro. Delegated administration is a Pro capability, enforced wherever a delegated administrator
is resolved — without a licence such a user is a reader. The Exchange
Online connector has been removed from the feature list: no version of the product applies it yet, and
listing it offered a capability that does not exist.

## v2.4.381 — Defender XDR role assignments fixed (for real), and the Templates cards adopt existing groups

**Defender XDR role assignments are created.** The v2.4.380 fix did not solve the problem: every new Defender XDR role assignment was still refused by Microsoft ("The roleAssignment field is required"). The cause was a type annotation in the request that the service rejects, even though Microsoft's own example includes it. It has been removed. Microsoft answers a successful assignment with a redirect that cannot be followed securely, so the assignment is now read back by group and role, and it counts as failed only when it cannot be found. After upgrading, the next engine run assigns every Defender XDR group that is waiting for its role.

**The Templates cards adopt existing groups.** Importing a permission template from the portal now plans exactly as the import script does. A pack group that the environment already defines, under the same name or an older tag, or in another group type, is adopted instead of being offered a second time, and the card says how many groups it adopts. Before, the portal could offer duplicates of groups the environment already had.

## v2.4.380 — groups always deployable, workload assignments held per workload, templates imported by script, Defender assignments fixed, and the Pro edition enforced

**Groups are always created; only the workload role assignment waits.**
- A permission group is created whether or not its workload is ready.
- A *new* Intune, Defender XDR, Power BI or other workload role assignment is held while that workload's prerequisites are not green (failed, incomplete or never checked). The run reports it as held, with the command to run, and it is assigned on the first run after the prerequisites turn green.
- Azure role assignments are held only when the prerequisite check ran and found a problem, never merely because it has not been run.
- Existing assignments, removals and updates are never held.
- Staging is never blocked: the Templates cards, the wizards and Coverage & gaps show an amber note where an assignment will wait.

**Import permission templates by script (infrastructure as code).**
- `Import-PimPermissionTemplate.ps1` imports named packs into an environment. It adds only what is missing, names groups by that tenant's own convention, keeps a group and its workload role together, takes a snapshot before every change and audits it. A second run changes nothing, and `-WhatIf` shows the plan.
- A pack group that the environment already defines, under the same name or under an older tag, is **adopted** instead of being defined a second time.
- `Invoke-PimTenantPrep.ps1 -Config` prepares many environments from one configuration file: the workload prerequisites with the options you choose, then the packs. One environment's failure does not stop the others, and it ends with a summary per environment.

**Defender XDR role assignments work.** An assignment now carries the directory scope Microsoft requires, and a newly created custom role is read back by name when Microsoft answers with a redirect.

**Licensing: the Pro edition.**
- **Free:** everything for a single tenant, including Entra ID roles, PIM for Groups, administrative units, Azure RBAC, Intune and Defender XDR, policies, drift, the wizards and the template import.
- **Pro, single tenant:** Coverage & gaps and discovery, the Power BI / Exchange Online / app-role / Azure DevOps / Dataverse / Business Central / Power Platform connectors, revoking current delegations, access review campaigns, the second approver, delegated administration scopes, the tier-impact report and the evidence export.
- **Pro, multi tenant:** MSP managing and managed tenants (publishing, downlink, replication and the fleet views).
- Without a valid Pro licence bound to the tenant these features are off in the engine, the jobs and the portal, which says why. **Settings › Licence** shows the licence status and the command to register a licence file. For a licence, contact info@invardia.com.

**Workload prerequisite script.** `-EnableSentinel` (opt-in) enables Microsoft Sentinel on a dedicated, empty security workspace, registering the Sentinel resource providers first. The Power BI and Data Operations checks read the right values.

**Upgrade note.** Install your Pro licence **before** upgrading if you use MSP or any Pro feature listed above. Otherwise those features stop at the upgrade. Run the workload prerequisite script once for Intune, Defender XDR and Power BI, or their new role assignments are held.

## v2.4.379 — two policy templates per kind with stable ids, per-kind defaults, and template imports gated on green prerequisites

**Policy templates: one Standard and one RequireApproval for every kind.**
- **PIM for Groups:** `Groups_Standard` and `Groups_RequireApproval`, formerly `default` and `approval-required`.
- **Entra ID roles:** `EntraIDRoles_Standard` and `EntraIDRoles_RequireApproval`, unchanged.
- **Azure roles:** new `AzureRoles_Standard` and `AzureRoles_RequireApproval`. Azure roles used the Entra ID templates until now; `AzureRoles_Standard` has exactly the same rules, so nothing changes in your tenants.

**Stable ids, so you can rename a template.**
- **Id and name:** every template has a fixed id and a display name you can edit on the Policy templates page (SuperAdmin).
- **References:** rows refer to the id, so a rename changes nothing that is applied.
- **Old references:** `default` and `approval-required` in existing rows keep working as permanent aliases. On first start your stored templates move to the new ids, keeping your changes.

**A default template per kind, in Settings.** The Policy templates page has one default for groups, one for Entra ID roles and one for Azure roles (SuperAdmin). A row without a template uses its kind's default. The shipped defaults match what was applied before.

**A template picker wherever you delegate.**
- **Where:** every delegation wizard and the grid's PolicyTemplate column, for groups, Entra ID roles and Azure roles.
- **What it offers:** only templates of the right kind, with "Use default" showing the current default.
- **New:** the Project and Role-group wizards gained the picker, and the Departments, Organization, Projects and CrossOrg grids gained the column.

**Permission-template imports are blocked until the workload's prerequisites are green.**
- **The rule:** a pack whose workload prerequisites are red or amber (failed, incomplete, never checked, or older than 30 days) cannot be imported.
- **What you see:** the card says why and gives the command to run.
- **Packs with no prerequisite workload** are not affected.

**Workload prerequisite script.**
- **`-EnableSentinel` (opt-in):**
  - **What it does:** enables Microsoft Sentinel for the Defender Data Operations roles, on a dedicated security workspace that it creates empty when missing.
  - **Prerequisites it handles:** it registers the Sentinel resource providers first.
  - **What it refuses:** PIM's own log workspace, where Sentinel would bill every log line.
- **Power BI:** the engine identity's membership of the admin-API group is now read correctly. A managed identity was missing from the plain member list, so the check reported "not added" although it was.
- **Replication delay:** a newly created group is read back with retries.
- **Data Operations:** the permission check reads the permission id, not its display name. The guidance now says Data Operations follows Microsoft Sentinel.

**Upgrade note.** The first start of this version renames the stored group policy templates to their new ids. An environment rolled back to an older version afterwards cannot find `default` and skips group policies with a warning; it changes nothing. Upgrade forward.

## v2.4.378 — coverage and gaps across every workload, Defender roles managed end to end, and your MSP registry in the Manager

**Coverage & gaps: one page for what is delegated and what is not** (Reviews & controls).
- **Covers:** Entra ID roles, Intune, Defender XDR, Power BI, Azure subscriptions and management groups, and PIM for Groups.
- **Status:** each item is *covered*, a *gap*, an *orphan group*, an *unmanaged binding*, *wrong permissions*, an *unmanaged privileged group*, or *not checked* (with the reason).
- **Proposals:** every gap comes with a ready proposal (the group and its role, named by your own convention), all ticked. Stage the ones you want into Pending changes.
- **PIM for Groups:** groups that PIM for Groups manages but PIM does not define (for example one gating an HR application) are shown for review with what they grant, and are never adopted automatically.
- **Updates:** the page is refreshed by a scheduled check, and new gaps are mailed.

**Defender XDR custom roles, managed by PIM.**
- **Defining a role:** a Defender binding can carry the role's permissions and data sources.
- **What PIM does:** it creates the custom role named like the group, corrects its permissions when they differ, and assigns it with the right data sources. It reports a role whose live permissions differ as *wrong permissions*.
- **Defender template v3:** the Data Operations Operator and Reader groups, internal's Scope-Clients / Scope-Servers variants with their data sources, and the Security Posture Operator with posture (not security operations) permissions.
- **When a tenant is not ready for Data Operations:** a role that needs Microsoft Sentinel connected to the Defender portal says so, and names the prerequisite script, instead of a bare Graph error.

**A group and its workload role are imported together.** In a permission template, ticking a group ticks its role and the other way round, and an import never takes half of a pair. A new workload group is held back, never left without its role, while that workload's step is turned off or cannot be read.

**Defender and Intune discovery.**
- **The jobs:** new scheduled jobs read the live Defender and Intune role catalogs, and Microsoft's Defender permission catalog.
- **What they report:** new roles and new permission groups that no template covers.
- **Live orphan warnings:** a workload group with no role, and a role held by a group PIM does not define, are warnings on the drift page. A hand-made role assignment is shown for review and does not count as drift.

**Workload prerequisites.**
- **The script:** `Initialize-PimWorkloadPrereqs.ps1 -Workload DefenderXdr|Intune|PowerBI|AzureRbac|EntraRoles` checks each workload's prerequisites. It fixes what an API can fix and gives the exact portal step for what only a person can do.
- **In the Manager:** every template card, the workload wizards and Coverage & gaps show a chip: green when the prerequisites were checked OK, amber when never checked or stale, red when something is missing. Each chip carries the command to run.

**Managed tenant registry and replication overview** (MSP master).
- **Managed tenant registry:** a page to register and edit your managed tenants (name, the master's copy of the ring, tags, enabled), instead of a setup script. The script and the page now share one writer.
- **Replication overview:** lists every direct group, permission group, nesting, role binding and admin you replicate, with the tenants each one reaches. It is computed by the same plan every tenant runs. Filter it by tenant to see exactly what one customer gets.

**Policy templates.**
- **The page:** Audit & Settings → Policy templates lists every activation policy in plain words, with the delegations that use it.
- **The delegations table:** it now has a policy column, so a delegation can be switched to a template that needs approval.
- **Owners on Azure delegations:** these now take effect.

**Fixed: Azure permission groups were never created.** The Azure wizards added the Azure role assignment without the group's own definition, so the engine could never create the group. The group definition and its assignment are now added together, as in v1. *Check for problems* now warns about an Azure delegation whose group is defined only by a discovered-resource row, because the engine never creates that group.

**All three policy types in every wizard.**
- **What the wizards now offer:** you choose the group's activation policy, and for an Entra or Azure delegation also the Entra role or Azure role activation policy. Each list shows only the policies of its own type.
- **In the delegations table:** all three can be changed for existing delegations.

**Also in this release:** workload groups stay connected to their workload, and "not checked" is never "in sync" (below).


**A workload group and its role belong together.**
- **The warning:** a group meant for Intune, Defender XDR or another workload now gets a warning when its role in that workload is not set up. It appears in *Check for problems* and on the engine job.
- **The same check runs the other way:** a workload role given to a group that PIM does not define is flagged too.
- **When the Intune or Defender step is turned off:** the engine says so, naming each group that is left without its role.

**Intune template, version 2.**
- **Contents:** the six classic roles plus Endpoint Privilege Manager, Endpoint Privilege Reader, Intune Role Administrator and Multi Admin Approval Policy Manager, on the WDP plane.
- **Levels:** managers and administrators L3, operators L4, readers L5.
- **Each group comes with its role:** every group ships together with its Intune role assignment, so an import never creates a group that holds nothing.
- **Not included:** Cloud PC, Windows Autopatch and Organizational Messages roles. They are not Intune roles (they use their own role systems), so they were left out rather than shipped as groups that could never receive their role.

**"Not checked" is never "in sync".**
- **On the drift page:** an area that was skipped (the feature is off) or could not be read (no permission) now shows *not checked* with the reason, instead of counting as in sync.
- **In the engine:** an Intune or Defender read that is refused now fails that area rather than planning changes on a blind read.

**Your naming convention, everywhere.**
- **The fix:** names built for discovered Azure, Power BI and Power Platform resources, template imports, the portal's group facets and group retirement now follow the tenant's own group-name pattern instead of assuming `PIM-`.
- **Safer workload binding:** a workload connector binds a group by its exact name only.

**The replication preview and what is actually sent now agree for admins.** An admin with no management mode stays on the master tenant. It is shown that way in the preview and listed under *not published*, instead of being previewed as replicated but never sent.

**Defender XDR discovery works.** It now reads Defender roles from the right Graph API version. A read that fails is reported as a failed job, instead of looking like "no roles".


## v2.4.377 — admin account domain per tenant, and the engine now uses your naming

**Admin account domain, per tenant.**
- **The setting:** **Settings → Admin account domain** is a dropdown of this tenant's verified domains. The default is *Tenant default domain*, which is what v1 did.
- **Who uses it:** the engine, the New admin account wizard and managed tenants all use this one value.
- **On a managed tenant:** admins replicated from the MSP master are created at the managed tenant's *own* admin account domain. The master's domain is never carried over.
- **In the wizard:** the New admin account wizard defaults its UPN suffix to this setting and lists the verified domains. On an MSP master it explains that a replicated admin gets each managed tenant's own domain.

**Fixed: the engine ignored your naming conventions.**
- **The bug:** naming set in Settings (group and admin name patterns, the admin domain) reached the Manager but not the engine. Names the engine builds itself, for example for discovered resources and hybrid AD accounts, used the shipped defaults.
- **Now:** the engine reads the same settings the Manager shows.

**Fixed: imported v1 admins showed as "not defined".**
- **The bug:** the validator looked admins up only by their full sign-in name. A v1 admin row has only a user name; the domain is added when the account is created. So every membership of an imported v1 admin was refused as *not defined* and blocked Commit, although the admins were stored.
- **Now:** the validator matches an admin by user name as well as by full sign-in name, the same way the engine does.
- **The import check:** it no longer fills in a stand-in domain, so it sees exactly what the Manager sees.

**Fixed: revoking an Entra role that was not assigned through PIM.**
- **How it works:** A permanent assignment made outside PIM (v1, the portal, or the older API) has nothing for PIM to remove, so revoke handles it by its kind (below).
- **Now:** revoke first reads what is live:
  - **Assigned through PIM:** removed through PIM, at its real scope.
  - **Permanent:** the assignment itself is deleted.
  - **Held through a group:** refused, pointing at that group.
  - **An activation of an eligible assignment:** refused, pointing at the eligibility.
- **The result:** the queue entry says which kind of assignment it was.

**Every wizard says whether a row is replicated.** On an MSP master, the Replication section is unchanged. On a managed tenant, each create wizard now shows a short note: *Local to this tenant — not replicated*.


## v2.4.376 — replication that reaches its tenants, plain words, and pages instead of anchors

**Fixed: a group set to *Replicate to managed tenants* reached no tenant.**
- **When it happened:** the master replicated no admin memberships yet.
- **What went wrong:** the managed tenant's plan skipped all group definitions in that case. Groups, nestings and role bindings set to replicate on their own were never sent, and the preview said "0 of N tenants".
- **Now:** they reach every tenant their ring and tags admit. The preview and the real pull run the same code, so both are fixed.

**Replication, in plain words.**
- **Options:** *Follow (default) — sent only when a replicated row needs it*, *Replicate to managed tenants*, and *No replication to managed tenants — master tenant only*. The duplicate Follow entry and the "MSP-local" wording are gone.
- **Rings say which way they narrow:** Ring 0 reaches every managed tenant, Ring 1 reaches rings 1 and 2, and Ring 2 reaches only ring-2 (pilot) tenants. Each tenant's ring is shown next to its name.

**Every menu item opens its own page.**
- **The change:** *Manager access & roles*, *Emergency access (break-glass)* and *Mail templates* are separate pages instead of links into Settings.
- **Emergency access:** the break-glass accounts and the emergency override share one page.
- **Renamed:** *Review standing access* is now **Review current delegations**.

**Wizards:**
- **Activation policy:** *Delegate a permission — Start here* now asks which activation policy the delegation uses (default, or a template, for example one that needs approval), like the advanced wizards.
- **Role-assignable is locked to Yes** for a permission group that grants an Entra ID role, because Entra refuses the role otherwise. The validator's Fix-all and the define-group dialog follow the same rule.
- **"Show roles that already have a delegation group"** now also counts delegations shown on the Delegation Map and ones you have just staged. It says so when the stored list could not be read.

**Importing v1 CSV files is checked first.**
- **The check:** `setup/Invoke-PimCsvImportCheck.ps1` validates a folder of v1 files before anything is written. It runs the same rules as the Manager's validator, plus file checks: encoding, delimiter, columns and duplicate keys. Engine state files are skipped.
- **The import:** `Migrate-PimToSql.ps1` runs the check first and refuses on any error. `-ValidateOnly` changes nothing. The import adds and updates by key and never deletes. A row that differs from what is already stored is refused unless you choose `-OnKeyConflict`.
- **Keeping rows on the master:** `-ForceLocal` imports everything as master-tenant-only.

**Process is a permission group.** It is no longer offered as a direct group, and the wizard dialogs no longer scroll sideways.

**Permission templates show what they add.** Each template card has a **Show** button. It lists every new permission (the group, what it grants and where), each with a tick box. **Import** stages only the ticked ones.

**Menu badges only count work that needs you.**
- **Pending changes:** the count disappears once you commit. Committed entries wait for the engine and are still listed on the page.
- **Review current delegations:** no longer shows its row count in the menu.

## v2.4.375 — break-glass needs two people, the emergency override works, and a tidier Manager

**Break-glass accounts need a second SuperAdmin.**
- **What it protects:** the break-glass list exempts accounts from being revoked, disabled or offboarded, so one person should never be able to change it alone.
- **How a change works:** saving raises a *request*, showing the change, your justification and a 72-hour expiry. A different SuperAdmin approves or rejects it; you can cancel your own.
- **Checks on approval:** it applies only if the list has not changed in the meantime, and every step is audited.
- **Always on:** it does not depend on the optional maker/checker setting.
- **Only one SuperAdmin?** An environment with a single SuperAdmin uses the new operator script `Set-PimBreakGlassAccounts.ps1`, which is also audited.

**The emergency override works, and says what it does.**
- **What the card explains:** the passphrase is checked, then approval is switched off on the chosen groups within about a minute and their owners are notified. Nothing is granted: responders still activate through PIM. Approval comes back automatically at expiry.
- **Passphrase status:** the card now shows whether a passphrase is configured, and it is refused clearly when not.
- **Why it could not be used before:** the passphrase could not be read in the hosted Manager. That is fixed.
- **New operator script:** `Set-PimEmergencyPassphrase.ps1` stores only a hash of the passphrase in your key vault and connects the Manager to it.

**A tidier Manager:**
- **All records** now has a compact entity list with a filter, and the table uses the full width.
- **Departments & owners** has its own page under Access, instead of being buried in Settings.
- **Approvers / owners removed:** that separate list was never used. Approvals always come from the department's owners. Anything stored in it is shown once on the new page.
- **Organisational dimension removed:** that Settings choice is gone. Departments, organisations and projects are their own group types, and role groups are always called role groups.

**Upgrade notes:**
- To use the emergency override, choose a passphrase and run `Set-PimEmergencyPassphrase.ps1` once per environment.
- To change break-glass accounts in the Manager, make sure each environment has at least two SuperAdmins.

## v2.4.374 — missing admin sign-in methods are a warning, not a blocker

Since v2.4.370 the Manager has checked each administrator's registered sign-in methods against the tenant.

**The problem:** an administrator with no strong method yet, typically a newly created account that has not used its temporary access pass, was reported as an **error**. Validation errors block every commit, so a normal new-admin situation blocked all changes on the environment.

**The fix:** both checks — "no required method" and "only weak methods" — are now **warnings**. They still appear on Validate, and they no longer block a commit. They describe the live directory, not the data you are saving, and nothing in the grid can fix them.

**Upgrade note:** none.

## v2.4.373 — one rule for disabling an admin, PIM-eligible Azure connector, and a hardened image

**Security:**
- **Disabling an administrator needs a second person on every path.** Saving a grid change that would disable an admin holds only that change and raises an offboard approval. The trigger is AccountStatus Disabled or Revoked, a retire lifecycle, or a disable date that has already passed. The rest of the commit is saved as normal. The Manager shows what was held and lets you raise the approval. The account editor follows the same rule.
- **The Azure RBAC workload connector creates PIM-eligible assignments.** Every shipped connector on a PIM-capable surface now creates eligibilities.
- **The container image runs as a non-root user,** and its base images are pinned by digest.
- **A master can publish a signed central-kill manifest.** Managed tenants already honour one. The new operator script signs it with the master's own key, and it can also withdraw one.

**Other:**
- **New environments** now use the scheduled (cron) job model by default. An existing environment that already runs always-on workers keeps them.
- **App Service text removed:** the DNS guidance no longer mentions App Service, whose hosting path was retired.
- **Faster test suite:** the whole offline suite now runs in about 7–10 minutes, down from about 30, with every assertion kept.

**Upgrade note:** the image runs as a non-root user. If you point log or sync folders somewhere other than the defaults, make sure that user can write there.

## v2.4.372 — you control how often managed tenants update, and escalation mail is safe

**Update cadence is now set in the Manager.**
- **Managed tenants:** the Job schedule shows **Managed-tenant pull**, with an on/off switch, an interval from 5 minutes to a day, and **Run pull now**.
- **Masters:** it shows **Publish to managed tenants**, with the same controls and **Publish now**.
- **Where it lives:** each environment keeps its own setting in its own database. Nothing is set centrally.
- **Publish on commit:** when you commit a change on a master that is replicated to managed tenants, a publish is requested automatically. Managed tenants can pick up a change within minutes instead of the next day.
- **Unchanged until you change it:** an environment with no setting stays on the daily cadence.
- **Failures:** a failed run is retried sooner, then backs off.
- **Least privilege:** the publish job reads and writes only its own schedule rows.

**Lifecycle escalation mail is safe to leave on.**
- **Alert setting:** escalations follow your alert setting for expiring access. When it is off, nothing is sent.
- **Mail off or no sender:** a turned-off mail switch or a missing sender is reported as held, not as a failed job. The mail goes out once mail is enabled.
- **No backlog storm:** the first run after upgrading records what is already due without mailing it, so nothing arrives all at once.
- **Reminder cap:** at most one reminder per stage, and none after the date has passed.
- **Recipients:** mail goes to the owners of the sponsor department.

**Other fixes:**
- **Workload delegations:** a delegation with several workload roles is refused with a clear message (one role per delegation). It used to keep only the last role silently.
- **Replication rings:** any whole number is now a valid replication ring. The validator no longer "fixes" a valid ring 3 down to 2.
- **Ring labels:** on a master, the ring shown for a managed tenant is labelled as the master's copy. The managed tenant's own ring decides.
- **Tenant-list refresh:** the Manager's refresh no longer reports a failed step it could not run.
- **Stale secrets:** redeploying a managed tenant's pull job removes secrets it no longer uses.
- **Job status:** a job that does not apply to an environment is shown as skipped, not as a clean run.

**Upgrade note:** after upgrading, each pull and publish job runs once and then follows its schedule. The default is daily from that moment, instead of at a fixed hour. Set the interval you want in the Manager's Job schedule.

## v2.4.371 — no false removal alarms, and the managed-tenant pull works again

A corrective release for two problems that appeared once v2.4.370 was running. Nothing was removed, disabled or
deleted by either one.

- **A plan never raises a removal alert.** v2.4.370 fixed the safety alerts so that they are really sent. The nightly
  read-only convergence check (a plan, which never changes anything) counts the live items that are not in the
  desired state and runs them past the removal budget. It therefore mailed an "engine failure: removal budget
  tripped" alert about a run that could not remove anything. A plan now only logs that finding. The alert is kept for
  real runs, where the budget actually holds changes back.
- **The managed-tenant pull works where nobody configured a kill switch.** By default the
  pull looks for a central kill manifest next to the bundle. The job result
  says how to enforce a kill switch.
  A kill location you configure explicitly is
  still checked strictly.
- **The update-ring tools read the ring channel correctly** when it is served as a binary download. Before this, the
  drift check, the sync and the updater installer reported "nothing approved".

**Upgrade note:** none.

## v2.4.370 — a full code review, and every finding closed

This release is the result of a line-by-line review of the whole v2 product. It closes every finding that review
produced. Most changes are about **safety features that must never quietly do nothing** and about **data that must
never be lost by an edit**. It is recommended for every installation. Read the upgrade notes at the end. A few
changes make the product refuse something it used to allow, and they say so when they do.

**Security**
- **The Manager page escapes every name it shows.** Names written into desired state (group,
  account, administrative unit or tenant names) are escaped before they are placed in the page, so a
  name is always shown as plain text.
- **A hosted Manager trusts identity only from a real sign-in layer.** On hosts with no sign-in layer in front, the
  identity headers are refused, and a request with no signed-in user gets *401 sign in required*.
  A new Manager is created closed and opens only after its sign-in is configured and verified.
  Sign-in also requires an explicit choice of who may use it: named people or groups, or all member users of
  the tenant (never guests).
- **An administrative-unit delegation stays scoped to its administrative unit.** The resource-delegation wizard
  stages an AU-scoped assignment, and the engine refuses a tenant-wide
  row that claims an AU scope.
- **Delegated (portal-profile) administrators see and change only their own slice.** The data grid returns only
  the rows in their scope. Their commit is merged into the full set, so rows outside their scope are never removed.
- **Two administrators editing the same data at once can no longer overwrite each other.** A commit made against
  data that changed since it was loaded is refused. You are offered a reload that keeps your staged edits.
- **Alerting webhook addresses are hidden from read-only users.** Bug reports sent from the Manager or the
  Activator include your sign-in name, tenant id or raw error details only when you choose to include them.
- **Master→managed-tenant bundles:** anti-rollback is enforced on the scheduled pull, with the last applied version
  kept in the managed tenant's own store. A signing key can be revoked. A central kill switch is honoured. The
  publisher refuses to publish when it cannot read a
  projection table.
- **PIM Activator:** the extension's site access covers only the Microsoft sign-in, Graph and Azure endpoints it
  uses, and its sign-in tokens are kept only for the browser session (the extension update ships separately).
  Deploying the Activator's browser policy no longer overwrites your organisation's own extension policies.
- **Least privilege in setup:** Exchange administration for the engine is activated through PIM and time-bound.
  Root-level User Access Administrator is opt-in. The bundle publisher gets a
  read-only database user. New installations create the SQL administrators
  group as role-assignable, and an existing group that is not role-assignable is reported as a security finding.

**Safety features**
- **Break-glass (emergency override) is applied by the engine.** While an override is active, approval is switched
  off on the scoped groups. When it expires, the linked policy is restored. Every step is audited.
- **Break-glass accounts are managed in the Manager** (Settings), stored in SQL and read by both the Manager and the
  engine. PIM never revokes, disables or offboards these accounts. If the list cannot be read, PIM protects
  everyone and says so. It never guesses.
- **The three safety alerts are sent:** the removal budget, the account-disable circuit breaker and the
  policy mass-change hold. A failed send is recorded as failed.
- The offboard safety gate applies every time. Setting a
  disable date in the past raises an offboard approval.
- Lifecycle escalations, the two authentication and activity checks, the ServiceNow intake and "Newly discovered
  resources" are all SQL-backed now, and they act on what they find. Access-review screens show real data or say
  *unavailable*. They never show sample data.
- Revoking sessions shows *queued*, not done. "Mark for manual removal" works. Guest onboarding invites the guest's
  real address, and failed invitations are reported.

**Your data**
- Saving departments in Settings keeps every other column of the department definition, including its ring,
  target and replication settings.
- Validation quick-fixes act on the row they name, including after an earlier fix removed a row. Staged edits
  survive a reload, and the pending-change badge counts real changes.
- Template approvals and ring promotions are stored in SQL. Deploying a template writes desired state for the
  engine to apply.
- Re-running the SQL migration can no longer delete rows added or edited in the Manager since go-live.

**Updates and rings**
- An environment with PIM deployed but no update ring configured is no longer rolled by host-side tools unless the
  operator names an explicit override *and* a version.
- The version drift check compares each environment with its own ring's approved version.
- A skipped smoke test is no longer treated as a pass.
- A deploy that would move an environment backward fails.
- The template catalog follows the environment's update ring. Customer-ring environments receive only fully
  promoted template entries.

**Removed** (unused, superseded or unsafe): the proof-of-concept engine container, the SAS-based bundle transport and
its helpers, the pre-v2 MSP and lab scripts, the App Service hosting templates, and the unused local-store tables
(existing tables are left in place; nothing is dropped).

**Upgrade notes**
- A **new** Manager is created closed until its sign-in is configured, and it needs an access choice (named
  principals, or all member users). Existing Managers keep serving behind their current sign-in.
- Environments rolled from the deploy host must carry an update ring. Every environment deployed with the current
  tools already does.
- Break-glass accounts set through the old environment variable still count. Move them into Settings when
  convenient.
- Every managed-tenant pull now checks for a central kill manifest; "not present" is normal.

## v2.4.369 — three screens that did the work and did not say so

This release is about **feedback**, not new capability. In each of the three cases below the product did
exactly what it was designed to do — and the screen did not tell you, so it looked as though nothing had
happened. Nothing was ever lost or wrongly applied. It is recommended for every installation that uses the
PIM Manager; nothing in the product's behaviour towards your directory changes.

- **"Revoke selected" on Review standing access now reports what it staged — and what it could not.** You
  could select rows, type a justification, press **Revoke selected** and get no staged change, no error and
  no message at all. Two things caused that. Some kinds of standing access — in particular Azure resource
  role assignments — were being handed on to the queue without the one detail that identifies the
  assignment to remove, so the queue refused them; and the refusal had nowhere to appear, because the
  button had no message of its own and any failure further in was silently swallowed. Now the full details
  of each selected row are carried through, every row is checked **before** anything is staged, and a row
  that genuinely cannot be addressed is **refused on its own, with the reason**, while the rest are still
  staged. A short status line sits **beside the button** and is written on every outcome — working,
  staged *N*, refused *N*, or the error in plain words. Opening the tab re-arms the button, so it can never
  be present, enabled and inert. The confirmation no longer claims the click removes access: it says the
  rows are **staged as pending changes** and that nothing is revoked until you commit.
  *Why it matters:* a bulk clean-up of standing access is one of the few screens where doing nothing and
  succeeding looked identical.

- **The change queue shows what you just committed, by default.** Commit a configuration or delegation
  change and it is saved immediately — but the list underneath was showing **open directory actions only**,
  under a counter describing those, beside a line reading "no configuration edits waiting". Everything on
  the screen was true and the whole read as *"my change vanished"*; you had to know to switch a filter to
  see your own commit. Now the page opens on **the queue and recent commits together, in one table**, with
  a **state** column that says which is which — a committed configuration change shows as **saved**, with
  *"saved to desired state · the engine applies it on its next run"*. The counter is computed from the rows
  actually shown and names anything it is hiding. The message you get after committing reports the
  server's own per-item numbers (added / removed / changed), says where it went and what happens next, and
  **stays on screen** — including after you press **Refresh**, which now adds to it instead of erasing it.
  The "nothing is waiting" line now separates *nothing is waiting to be committed* from *what you just
  committed is already saved, and listed below*. **Open queue only** is still available as a filter; it is
  simply no longer what you land on.
  *Why it matters:* the one screen you go to after a successful commit was the screen that made a
  successful commit look like a lost one.

- **The Manager shows which update ring the environment is on.** Until now the release ring that decides
  which version an environment may move to was only visible to someone who could read the update job's
  configuration — the Manager itself never said it. The ring now appears **beside the mode badge** in the
  header, marked only when it needs attention (behind, held, or the last update failed), with an
  **Updates & ring** panel under **Jobs** giving the version running now, the version that ring approves,
  the last update run and the last successful one. The nightly update records each of its runs — including
  the runs where it deliberately refused to move — into the environment's own database, and the Manager
  reads that. An environment that has not run an update since upgrading honestly shows **"not recorded
  yet"** rather than a guess, and a record older than two days is flagged as stale instead of shown as
  current. The panel is **read-only by design**: changing a ring stays a deliberate act on the environment's
  update job, and the Manager offers no control that writes one.

**Upgrade note:** none. The two Manager fixes take effect as soon as the new version is running. The ring
display fills in after the environment's update job has run once — until then it correctly reads
"not recorded yet".

**Interested in the licensed (multi-tenant) edition?** Mail **info@invardia.com** for information.

## v2.4.368 — an environment never updates itself backward, and the update ring you configure is the ring you get

This release fixes two defects in the automatic update path of a hosted (subscription) environment. It
is recommended for every hosted installation. Nothing in the product's behaviour towards your directory
changes.

- **An automatic update never moves an environment to an older version.** Before it builds or rolls
  anything, the nightly update compares the version its release ring approves with the highest version
  the environment is known to have reached, and **refuses** to go backward — naming both versions, the
  ring that proposed the older one and the two ways out. It also refuses a target that is not a version
  number at all. A deliberate rollback is still possible, but only when it is explicitly switched on for
  that environment; it is off by default, and a run that uses it says so loudly. Forward updates, the
  "already on that version" no-op and the ring approval itself are unchanged — an environment still moves
  only to what its ring approves.
  *Why it matters:* an environment stays on the newest version it has reached, so
  a component that version added
  keeps working
  unattended.

- **The release ring you configure is the release ring that gets deployed.** The ring chosen for an
  installation was not being passed on to the update job, so the job was created on the built-in default
  ring instead — and a configuration that named no ring at all was read as the ring that takes every
  build. The chosen ring is now carried through; an installation that does not name one is told which
  default it is getting and why; an unreadable ring value stops the installation instead of being guessed
  at; and the installation **reads the ring back off the deployed update job** and fails if it is not the
  one that was asked for. A ring nobody verified is a version nobody chose.

- **The documentation now says plainly how the product is set up, updated and licensed.** The README
  describes the **six supported setups** by what they actually are — one tenant on its own, a service
  provider's managing tenant, or a tenant that provider looks after, each with where the platform runs
  and where its updates come from — and states that a tenant can start alone, be taken on later, and be
  detached again with its definitions staying in its own database. It also separates the **two ring
  systems** that were easy to confuse: the release ring that decides which *version* an environment
  runs, and the replication ring that decides which *managed tenants a definition reaches*. They are
  independent controls. Finally, the **free and paid editions** are set out in full, with the current
  status stated honestly: licence enforcement is **not switched on**, so nothing is restricted in the
  product today.

**Upgrade note:** none — both changes take effect as soon as a hosted environment runs this version. If
an environment has been running on a ring you did not intend, re-run the deployment naming the ring you
want; it is now applied and verified rather than silently defaulted.

**Interested in the licensed (multi-tenant) edition?** Mail **info@invardia.com** for information.

## v2.4.367 — MSP: the provider publishes from the cloud, managed tenants read a signed baseline over the network, and both sides can be deployed by a signed-in administrator

This release changes how a managed-service provider gets its signed baseline to its managed tenants.
Nothing changes for a single-tenant installation.

- **The provider's baseline is published by a job in the provider's own cloud environment, not by a
  management server.** A scheduled container job (daily, and on demand) reads the provider's store, builds
  the baseline and signs it with a **non-exportable key in the provider's key vault**. The job runs as its
  own managed identity and holds no certificate, secret or storage key; it may use only that signing key
  and write only to the baseline container. Before uploading it verifies the signature with the same
  verifier a managed tenant uses, and after uploading it reads the baseline back the way a managed tenant
  does and verifies it again — the run succeeds only if all of that happened. There is no management host,
  scheduled task or machine certificate left in the publish path.

- **Managed tenants pin the provider's signing key.** A baseline signed by the key vault key carries its
  public key, and that is not what makes it trusted: each managed tenant is configured with the key's
  identifier (given by the provider when the key is created) and refuses a baseline signed by any other
  key. More than one key can be pinned at a time, so the provider can change keys without breaking any
  tenant. Baselines signed the previous way (the product certificate) still verify, so an existing
  provider can move over without a gap.

- **No expiring read link any more.** Managed tenants used to read the baseline through a time-limited
  link that had to be renewed on a schedule with credentials from both sides. The baseline is now a
  **signed file reached over the network**, and the path depends on how the two environments are
  connected: where the provider's and the managed tenant's private networks are connected, the tenant
  reads it through a **private endpoint** and the storage has no public access at all; where they are not
  connected, the storage allows anonymous read of the baseline file only (no listing) from the networks it
  explicitly names. Either way trust comes from the signature, never from the network, and nothing in the
  access path expires.

- **A private-only deployment is a supported shape on both sides.** Provider and managed tenant can each
  run with a network-internal application environment and no public entry point, with the baseline store
  reachable only through the private endpoint. The name the store is reached by is published in each
  side's own private DNS, so neither side has to be given rights in the other's network. The database
  keeps no public entry point either: the build opens a time-boxed window for the deploying machine and
  closes it again when it is done.

- **Deploy as a signed-in administrator.** The one-command build can now run on an administrator's own
  sign-in instead of a deployment application with a certificate: leave the deployment identity out of
  the build configuration. Before anything is changed it checks that the sign-in is a person in the right
  tenant and subscription and that no application credential is lying around in the session, and every
  step then runs on that sign-in. The certificate mode is unchanged.

- **The one-command build completes on a new pair.** Several defects found by building a provider and a
  managed tenant from nothing are fixed: the build now requires and forwards a network address plan (it
  used to stop at its second step), passes the right connection details to the database schema step,
  keeps single-value lists as lists, loads its store helpers where later steps can see them, and reports
  cloud errors instead of an internal "command not recognized" message. **Upgrade note:** a brand-new
  provider + managed tenant pair needs two small preparation steps before the two builds (each side needs
  one value the other side creates); the build guide lists them.

- **The provider's Manager says why a baseline is not verified.** The provider view's baseline banner now
  shows which key signed the baseline and, when it is not verified, the reason — for example that the
  Manager itself does not pin that key — instead of a bare "NOT verified". Certificate-signed baselines
  verify as before.

- **A tenant read that has no directory rights is reported as not checked, not as a failure.** The role
  map check used to report a red result when the identity it ran under simply could not read the
  directory; it now says so plainly and skips.

**Upgrade note (MSP only):** move the managed tenants first. Every managed tenant must run this version
and pin the provider's key **before** the provider's first cloud publish replaces the certificate-signed
baseline; a managed tenant on an older version refuses the new baseline and keeps its last applied state
until it is updated. The baseline pull job and the publish job are not rolled by the automatic updater in
this version — redeploy them with this version's image when you update a managed tenant.

## v2.4.366 — The MSP pair test can be pointed at any pair

- **The end-to-end test that proves an MSP master and its managed tenant work together is no longer tied
  to one specific pair.** It had two particular environments written into it, so it could not be used to
  verify a pair you had just built — which is precisely when you most want it. It now accepts a small
  configuration file naming the pair to check; anything the file leaves out keeps the previous default,
  so existing use is unchanged. A configuration file that cannot be found is an error rather than a
  quiet fall-back to the old pair, the run states which pair it checked, and the safety checks that keep
  this test away from production environments are applied to whatever pair is named.

## v2.4.365 — An activation policy for permission delegations, and the delegation table has a name

- **Permission delegations can now be given an activation policy in the wizard.** When you create a
  permission group (Entra ID or Azure), you can pick the activation policy it should use — including
  one that makes activation need **approval** — instead of that only being settable on roles. The list
  is the set of templates **your own tenant has**, including any you added or edited, and each is
  labelled with what it does. **"Use default" is the first choice and changes nothing**: a group
  created without touching the field behaves exactly as it did before. The four permission-group
  record types gained the column that stores it, and resource records gained the replication fields
  the other record types already had.

- **The delegation table has a name in the menu.** Changing an existing delegation — an eligibility
  from 90 to 365 days, or its policy to one that needs approval — was always possible in the records
  table, but that table was called *All records*, which describes the data rather than the job, so the
  one person who needed it could not find it. Access now has **"Delegations — edit in a table"**, which
  opens the same table narrowed to delegation records, with the same edit-then-commit flow. *All
  records* is still there as the raw view, and the narrowed list says it is narrowed and offers one
  click back.

## v2.4.364 — PIM never deletes an account, and the date that disables one is now called what it does

This release removes two ways an administrator account could be switched off or removed that the product
should never have had, and renames the date column that switches one off so it says what it does.

- **🔴 PIM never deletes a user account. Anywhere.** The offboarding sweep used to delete the account once
  a retention period had passed. That capability is **gone from the product** — not switched off, not
  hidden behind a setting, removed: there is no code path that deletes a user, in a single tenant, on an
  MSP master or on a managed tenant, whatever the data says. Offboarding keeps everything else — the
  account is disabled, its sign-in sessions are revoked, its privileged access and group memberships are
  removed, the notice is sent and every step is recorded — and then it **stops**. The account stays in the
  directory, disabled, until a person deletes it by hand. A test in the standard suite fails the build if a
  user-object delete ever reappears in the product.
  - **`DeleteAfterDays` is removed and no longer supported.** It is gone from the admin record, the
    Manager, the baseline sent to managed tenants, the samples and the docs — there is no field, no
    setting and no disabled switch left behind. Existing data needs nothing from you: a record that
    still carries the value is **accepted silently** and the column is removed the next time the
    schema preflight runs. (If the capability is ever wanted again it will be added back deliberately,
    with its own opt-in and approval step.)
  - The guided offboard sequence is now two steps (disable, then revoke access) instead of three; the third
    step used to schedule a deletion.
  - In the Manager, **"Flag for deletion" is now "Mark for manual removal"**, and the confirmation says in
    as many words that PIM never deletes the account.

- **🔴 An account is never disabled just because it is missing from your definitions.** Until now, a live
  admin account that matched your admin naming but was absent from the definitions was treated as something
  to deprovision — throttled by an opt-in, a circuit breaker and a removal budget, but still a disable.
  Every one of those guards limits *how many* accounts are switched off, not *whether the reason is sound*,
  and a half-loaded definition set looks exactly like "they left". The capability is removed, along with its
  setting. The **report stays**: each run still names every live admin account that is not in your
  definitions, so you can see them. Disabling one is your decision, made on its row. Group and membership
  clean-up is a separate mechanism and is unchanged.

- **`OffboardDate` is now `AutoDisableDate`, and the sweep only disables.** The old name promised more than
  the product does. On the date you set, PIM disables the account, revokes its sessions, removes its
  privileged access, sends the notice — and keeps the account. `Lifecycle = Retire` means exactly the same
  disable-only path.
  - **The date is now on the Admin accounts screen**, in its own column and editable per admin, with the
    effect spelled out, a flag when a date has already passed or falls within the next 14 days, and a flag
    when a row still uses the old column name.
  - **Upgrade note — your data migrates itself, and nothing is guessed.** Rows using `OffboardDate` keep
    working: it is still read. The schema preflight copies the value into `AutoDisableDate` and then removes
    the old column, in one idempotent pass. A row that somehow carries **both names with different dates**
    is **refused, not guessed** — the engine skips that admin entirely and the Manager shows an error naming
    both dates, because silently picking one is how an account gets disabled on a date nobody chose. Editing
    the date in the Manager clears the old column for you.
  - **Upgrade note — MSP master and managed tenants must both be on 2.4.364 or newer.** The baseline now
    carries `AutoDisableDate` instead of `OffboardDate`; a managed tenant on an older build would not
    recognise it.

- **Mail about an administrator now goes to their sponsor department's owners.** PIM's mail about an
  administrator account — the new-account notice and the Temporary Access Pass — is addressed to the
  **owners of the department that sponsors that administrator**, all of them, because a
  department
  outlives a reorganisation. Two exceptions are deliberate: an explicit forwarding address on the
  administrator still wins, because it is a decision written on that record; and a manager address on an
  existing record is still honoured so nothing stops working, but it is now reported as **legacy** in the
  Manager, the validator and the readiness check so you can move it to the department. When none of them
  resolves, PIM **refuses to send** and names what to set — the administrator's department, or that
  department's owners — instead of silently mailing nobody.

- **You can see each admin's sponsor department on the Admin accounts screen.** The department that sponsors
  an administrator decides who approves for them and where their mail — including their Temporary Access
  Pass — is delivered, and it was only visible by opening the admin. It now has its own column, with the
  department's owners shown on hover. Two gaps are called out separately, because they are fixed in
  different places: an admin with **no department** (fix the admin), and a department with **no owners**
  (fix the department). If the owner list could not be read at all, the column says *owners not checked*
  rather than claiming there are none.

## v2.4.363 — One command builds an MSP master or a managed tenant, and every admin gets a TAP

- **New: a one-shot build for an MSP master and for a managed tenant.** `tools/setup/Invoke-PimMspBuild.ps1 -Role
  Master|Slave -ConfigPath <file>` runs every step in order, from a machine-local file that holds ids and names only (a
  file that contains anything resembling a credential is refused). It covers:
  - hosting (the existing full deployment, with managed identities only);
  - the SQL admin group, now including the scheduler and Manager identities;
  - the scheduler's and the Manager's directory permissions, and the Manager's right to start the scheduler immediately;
  - the deployment scenario;
  - on the master: the registry, the baseline store, registering each managed tenant, publishing the signed baseline and
    a daily re-publish;
  - on a managed tenant: minting the read link, the pull job, and the weekly certificate-only link rotation.

  It signs in with certificates only and removes its temporary sign-in files when it ends. It shows the plan unless
  `-Apply` is given, can resume from any step with `-From`, and finishes by printing the steps that need a person —
  such as the first approval of policy changes, which is deliberately not automated.
- **New commands the build uses, also usable on their own:**
  - `Register-PimManagedTenant.ps1`: registers a managed tenant on the master with its ring and tags (it replaces a manual
    database step);
  - `Set-PimScenario.ps1`: sets the deployment scenario;
  - `Initialize-PimHostingAccess.ps1`: brings the directory permissions and the start-now right up to date on an
    existing environment;
  - `Register-PimBaselinePublish.ps1`: schedules the signed baseline publish.

  Each one checks the result after writing it and records the change in the audit trail.
- **A Temporary Access Pass is enforced for every Entra admin — on a single tenant, an MSP master and a managed tenant
  alike.** The "create TAP" setting can no longer turn a TAP off anywhere:
  - managed tenants store it as on, and it is no longer carried in the signed baseline;
  - the MSP fan-out and the central-admin registry command ignore a "no";
  - the validator reports a "no" as having no effect and offers a one-click fix;
  - the readiness check now requires every Entra admin to have a delivery address.
- **The deployment grants each identity its own permission set.** The
  Manager receives only its read-only set.
- **Fixed: the full deployment ignored the SQL admin group name and the troubleshooting identity**, and on a private
  database its access step looked up a setup job with an empty name. Both values are now passed through.
- **The deployment identity can now create and fill the SQL admin group**, so that step runs without manual help.

**Upgrade note:** to build an MSP pair, build the master first, then each managed tenant. The phased onboarding script
used before this release is superseded.

## v2.4.362 — The managed-tenant pull job needs no secret, and every retraction is reported first

- **A policy change held for approval is no longer a failed job.** When the policy mass-change safety check
  holds a set of policy changes, the job that ran into it is now recorded as **needs approval** — shown amber on
  the Jobs page, counted under "needs attention" on the Jobs page and the Home page, and raised as an operator
  alert that names the policy area, the number of changes and the exact approval command. It is never shown as
  passed and never as failed. This applies to the scheduler's engine jobs and to a managed tenant's pull job
  alike (the pull now ends "held" instead of "failed"). A genuine error in the same run still fails the job.
- **Admin lifecycle settings reach managed tenants as the master defines them.** An MSP admin's "create TAP"
  setting, provisioning date, TAP start date and delete-after-offboarding days now travel with the admin to
  each managed tenant. Previously a managed tenant filled these in with its own defaults (for example
  "create TAP" on), whatever the master said. Dates keep their exact value on every host.
- **A managed tenant's pull job can be allowed to remove what no longer reaches it — explicitly, and off by
  default.** `Deploy-PimDownlinkJob.ps1 -AllowRetraction` sets `PIM_DOWNLINK_ALLOW_RETRACTION=true` on the job;
  only an explicit true value turns it on, a mistyped value is reported and treated as off, and removals stay
  within the removal limit. Without it, retraction remains report-only.
- **The weekly baseline read-link rotation signs in with certificates only.** `Update-PimBaselineSas.ps1
  -CertLoginConfig <file>` logs in to the master and the managed tenant with each identity's certificate from
  the machine store (the file may hold only tenant, client, certificate thumbprint and subscription ids; any
  other field is refused) and removes its temporary sign-in profile when the run ends. Registering the weekly
  task now carries every sign-in input into the task; previously they were dropped, so a registered task could
  not sign in.
- **The managed tenant's scheduled pull job now runs without a client secret.** When no engine credential is
  supplied, `tools/setup/Deploy-PimDownlinkJob.ps1` runs the job's work as the job's own system-assigned managed
  identity — the same shape as the scheduler job. The deploy grants that identity the engine's directory
  permissions and adds it to the SQL admin group, so it can read the tenant's own domain, write its own store
  and apply the result. The user-assigned identity stays attached only to pull the container image.
  Previously a job without a secret ran as an identity with no directory permissions and could stage nothing.
- **Admins that stop reaching a managed tenant are reported, not removed.** When the master re-targets an
  administrator away from a tenant, that tenant's pull now reports the admin as "would remove" — exactly like
  groups and memberships already were — and removes it only when the removal is explicitly allowed, inside the
  removal limit. The list is kept in the pull's acceptance record.
- **Joining the SQL admin group waits for the directory.** A member that was just added is no longer reported
  as missing because the directory had not listed it yet; the read-back retries for a short, bounded time.
- Fixed: re-deploying the pull job with the system identity could fail on an internal parameter name.

**Upgrade note:** re-run `Deploy-PimDownlinkJob.ps1` for each managed tenant without `-EngineClientSecret`
to move an existing pull job onto its system identity (the job is recreated once, because an identity change
cannot be applied in place). A job deployed with an engine secret keeps working unchanged. A re-deploy without
`-AllowRetraction` leaves (or returns) the job report-only. To move a registered weekly read-link rotation off
secrets, re-register it with `-CertLoginConfig`.

## v2.4.361 — The nightly updater repairs its own database settings, and the database is administered by a group

- **The nightly updater no longer stops because its own database settings are missing.** If the updater job
  carries no database server, it now takes the server and database the Manager is already using, checks the
  schema with them, and records them on itself for the next night. Previously it refused every release and
  asked for the updater to be redeployed.
- **When the updater cannot sign in to the database, it says exactly who and what to do.** The message names
  the updater's managed identity (its object id) and the SQL admin group to add it to, instead of a generic
  sign-in error. As before, it never rolls a release whose database changes it could not check.
- **New: the database is administered by a security group.** `tools/setup/Initialize-PimSqlAdminGroup.ps1`
  makes a group (default `grp-pim-sql-admins`) the database server's Microsoft Entra administrator, with the
  environment's managed identities, the nightly updater, an optional troubleshooting identity and the previous
  administrator as members. It is safe to run again (a second run changes nothing), reads every change back,
  keeps Entra-only authentication on, keeps existing database users, and offers `-PlanOnly` to preview.
- **New deployments set this up automatically**, for public and private database servers. If the deploy
  identity is not allowed to manage groups, the deployment keeps the previous administrator and prints the
  command to run later.
- **Redeploying the nightly updater adds its identity to the group** when the group is the database
  administrator. It never creates the group or changes the administrator on its own.
- **Fixed: database additions shipped in a release now reach existing installations.** The nightly updater applied
  the shipped database schema only to a new database, so a column added by a release (for example the replication
  setting added in v2.4.360) could be missing on an existing installation while the update reported the schema as up
  to date. It now applies the shipped schema on every run, and refuses the update if a statement would remove data.

**Upgrade note:** nothing is required. To move an existing environment onto the group model, run
`Initialize-PimSqlAdminGroup.ps1 -PlanOnly` with a certificate identity that can manage groups, review the plan,
then run it again without `-PlanOnly`.

## v2.4.360 — MSP master: choose per admin and per group which managed tenants receive it

- **Replication targeting on the MSP master.** Every admin, membership, direct group (role, organisation,
  department, project, cross-org), permission group, nesting and role binding can now say whether it replicates
  to managed tenants — **No**, **Yes** or **Follow** (only when something that replicates needs it) — and to which
  ones, by **ring** and by **target**: tenant tags such as `tag:region:eu`, tags a tenant must carry together such
  as `tag:tier:gold+finance`, or named tenants. Ring and target combine: a tenant must be admitted by both.
- **Set it where you author.** Each Create wizard has a Replication section on its Review step, and the grid has
  the same fields with pickers. Both show **"This will reach: N of M tenants"** (names on hover), computed by the
  same logic the managed tenants run, plus a warning when a group is sent to a tenant only because something that
  replicates there needs it. The section and the columns appear only on the MSP master.
- **MSP sync settings appear only where they mean something.** A single tenant no longer shows "Sync to slaves",
  management mode, ring or slave tags on admin accounts, in the admin wizard or in the grid. A managed tenant shows
  only which admins it received from its MSP master, read-only. The Manager also refuses these settings when the
  tenant is not the MSP master.
- **Nothing changes for existing data.** With the new fields left blank, what is published and what each managed
  tenant receives is exactly as before.
- **Fixed: department, project and cross-org groups were not sent with the memberships that need them**, so a
  managed tenant received a membership into a group it could not create.
- **An admin or group marked as local to the MSP is left out of the signed baseline**
  unless something that replicates depends on it.
- **Fixed: the master's view of which admin reaches which tenant ignored targets and tags**, so it listed more
  tenants than the admin actually reaches.
- **Fixed: admin assignments had no Target column in the grid**, although the baseline reads it.
- **Removing replicated rows is now reported first.** When a row stops reaching a managed tenant, the sync reports
  it as "would remove" and removes it only when you run it with `-AllowRetraction`, within the removal limit.
  **Upgrade note:** a managed tenant's sync that relied on stale replicated rows being pruned automatically must now
  add `-AllowRetraction`.

## v2.4.359 — Install the community edition from GitHub into your own tenant

- **The public GitHub edition now installs end to end.** Clone the repository, create the deploy identity,
  and run the one-shot deploy with `-Scenario S2`: it builds the Manager image from your clone, stands up
  the Manager (scaling to zero), the scheduled engine job and the database in your own subscription, puts
  Microsoft Entra sign-in in front of the Manager, and makes you its administrator. See **Getting started**
  in the README.
- **The image builds from the public repository layout.** The build recognises a clone of the public
  repository and prepares its build context itself, using committed files only and never your local
  customer files, licences or keys.
- **The deploy identity gets the directory permissions the install needs.** `-GrantGraph` adds the three
  Microsoft Graph permissions the deploy uses to grant the Manager and engine their own permissions, and
  proves the identity can read the directory before the install starts.
- **A community install no longer fails on the in-cloud updater.** Without a published release feed the
  deploy skips that step and tells you how to update: `git pull` and run the same command again.
- **A deploy whose automated smoke test is not present is recorded as unverified — it is no longer rolled
  back.** Previously a missing smoke test counted as a failed health check.
- **Sign-in consent is granted even when the deploy runs as an application.** If the Azure CLI cannot
  grant admin consent for the Manager's sign-in registration, the deploy grants it through Microsoft Graph.
- **Fixed: creating the deploy identity could fail on a busy directory** (a new registration not yet
  visible), and an Azure CLI warning could be mistaken for the identity's id.
- **Documentation refreshed** for everything shipped since the previous public release, with new
  screenshots, a licensing section, code statistics and customer-facing release notes.

## v2.4.358 — Engine jobs run again in hosted environments

- **Fixed: engine jobs failed on 2.4.357 in container-hosted environments.** Keeping a copy of each job's
  output tried to reuse a console colour that a container console does not have, and the error stopped
  the job before it applied anything. Output is still kept for the Logs view, and showing it on the
  console can no longer fail a run.
- **Upgrade note:** if you run 2.4.357 in a container, update to this release.

## v2.4.357 — Job logs show what the run did, and recovered jobs stop showing as failing

- **Logs show the real run output.** The Logs button on the Jobs page shows everything a run printed —
  each area the engine checked, what it created or changed, warnings and errors — under the short
  summary. While an engine job is running, live tail shows its progress. The last three runs of each job
  keep their output.
- **Run now works for every scheduled check.** Run now on the convergence check and on the discovery jobs
  queues them for the scheduler, the same way engine jobs already worked, instead of recording
  "not implemented".
- **A job that failed and then recovered is no longer "failing".** Such failures show as "failed earlier,
  recovered" under History; only failures that are still standing need attention. Ack clears every
  standing failure of a job in one click.

## v2.4.356 — Drift items show names

- **Drift items name who and where.** An item that exists in the tenant but not in PIM now reads, for
  example, "admin-x@contoso.com -> member of group PIM-ROLE-... (Eligible)" instead of object ids. A
  principal the directory no longer knows is shown as "unresolved principal", still with its group. Names
  appear after the next drift check (Check now, or the 4-hourly run).
- **No more double listings.** The technical key is only shown when it adds something.
- **Access page:** a stray block of design text above the wizards is gone.

## v2.4.355 — Drift gets its own page, a tidier menu, and queued actions no longer wait for a long run

- **Drift: live vs desired is its own page** under Reviews & controls. It opens instantly from a check the
  scheduler runs every 4 hours, shows desired, live and in-sync counts per area, and each row expands to
  the differences. Check now queues a fresh check.
- **Menus make more sense.** Daily operations is folded into Reviews & controls; newly discovered
  resources and the job schedule have their own pages; Manager access & roles, the emergency override,
  permission template packs and mail templates are sections in Settings.
- **Queued actions apply during long engine runs.** A committed Temporary Access Pass re-issue or session
  revoke is applied between engine steps instead of after the whole run.
- **Change queue and badge.** Pending entries are listed first; the red badge counts only what needs you
  (pending or failed), and committed entries waiting for the engine show in blue.
- **Review standing access hides deleted principals** by default; tick "show deleted principals" to list
  and revoke them.
- **Access map and wizards.** Departments, organization, project and cross-org groups sit with the direct
  groups; suggestion lists show every value in use; audit entries name the real group, not its tag.
- **A group created in a run is used in the same run.**

## v2.4.354 — Faster membership checks see every existing membership

- **Nothing is missed by the faster check.** Microsoft Graph's per-person membership list can leave out
  some older group nestings, so 2.4.353 treated them as missing and re-checked them one by one (no changes
  were made). The engine now confirms anything that list did not return — and every removal — with a read
  of that group, and uses the full read if any part of the faster read fails.

## v2.4.353 — Changes apply in minutes, not a full engine pass

- **Only what changed runs.** A committed change starts only the engine steps for the kind of data you
  changed (for example, an Azure role delegation runs the Azure policy and assignment steps), instead of
  every step for the whole tenant.
- **The engine starts right away.** Commit and Run start the engine immediately instead of waiting for its
  next scheduled start, when the Manager is allowed to start the scheduler job. A run already in progress
  picks up new commits and queued actions as soon as its current step finishes.
- **Faster admin and nesting checks.** Routine runs read only the memberships of the admins and groups your
  rows name.
- **Every admin shows a type** in the admin accounts list, including admins created before the type was
  stored.

## v2.4.352 — Reviewing standing access no longer freezes the Manager

- **Active assignments come from a snapshot.** The scheduler reads active Entra role, Azure and PIM for
  Groups assignments every 2 hours (editable on the Jobs page). Review standing access, the Revoke tab and
  the Home expiring-access tile open instantly and show the snapshot time. Previously each open read the
  tenant live for minutes and blocked other Manager users.
- **Refresh queues a new read** instead of reading while you wait, and a completed revoke queues one
  automatically. A revoked row is marked "revoke queued" until the next snapshot no longer contains it.

## v2.4.351 — Manager fixes: Commit all, dialogs, recent commits, role lookup, New admin

- **Commit all includes queued actions** such as a pending Temporary Access Pass re-issue or revoke.
- **Dialogs open on top** instead of under the menu bar.
- **See what was committed recently** with the change queue's Show filter.
- **Less noise before committing.** Informational validation notes no longer raise the yellow banner.
- **Delegation wizards help avoid duplicates.** The Entra role picker hides roles that already have a
  delegation group, and the Workload field suggests workloads already in use.
- **"+ New admin" and "Give access" work again**, and Role lookup finds roles such as Exchange
  Administrator on the hosted Manager.

## v2.4.350 — Policy errors name the role and scope they concern

- **Failing policy items read as policies.** An Azure resource or PIM for Groups policy item under Engine
  logs & errors now reads, for example, "PIM policy for Azure role 'Reader' at management group X
  (template Y)" instead of showing an empty group and role.

## v2.4.349 — Complete audit of policy changes and revokes, safer admin onboarding

- **Policy changes are audited rule by rule**, with the value before and after, the template, and whether
  an approved mass-change plan applied it.
- **Revokes, Temporary Access Pass resets and session revokes are audited when they happen**: who asked,
  what was done to whom, how it was verified, and the outcome.
- **Initial passwords are never shown or saved** when creating an admin account from the setup tools;
  onboard the admin with a Temporary Access Pass.
- **A refused commit stays on Pending changes** and lists the blocking errors, with the rows they concern
  and a link to the fixes.
- **Template rows that still carry the placeholder subscription are no longer offered for import.**

## v2.4.348 — Delegations deploy as chosen, errors name real groups and roles

- **A delegation made Eligible in the wizard is written Eligible.** The role, project and permission-group
  wizards wrote every group-into-group nesting as Active. Entra ID refuses an Active membership of a group
  in a role-assignable group, so those delegations never reached the tenant. Nesting into a role-assignable
  group is now always Eligible.
- **Upgrade note:** validation reports any existing Active nesting of that kind as an error with a
  one-click "Set to Eligible", and the engine lists it under Engine logs & errors instead of skipping it.
- **New delegations get their PIM for Groups policy straight away.** Applying the template to a new group's
  untouched default policy no longer trips the mass-change safety brake. Changes to policies someone has
  already set are still guarded.
- **Engine errors say which group, role and scope they are about**, with a link to that scope's PIM
  policies in the Azure portal.
- **"Run now" on an engine job queues it for the scheduler** and says so; running jobs show as running.
- **Missing engine permissions are shown loudly.** The permission banner on Home turns red and names what
  the scheduled engine was refused.
- **The audit trail records what the engine changed** — every membership, role assignment and account
  change, with the real person, group, role and scope, and the job run that made it.
- **Commit re-checks your staged changes before refusing**, so a fix you just staged counts.

## v2.4.347 — Staged changes survive a reload or restart

- **Changes in Pending changes are no longer lost when the page reloads.** They are kept in your browser
  and put back after a reload (for example after a Manager update), applied on top of the current data so
  a colleague's commit in the meantime is kept. Nothing is committed for you. The page also asks before you
  leave with uncommitted changes.
- **Discarded queue entries are hidden by default**; tick **Show discarded** to see who discarded them and
  why.
- **Upgrade note:** on versions before this one, staged edits live only in the open page. Commit or note
  pending changes before updating an environment that runs an older version.

## v2.4.346 — Faster engine runs

- **Scheduled runs spend far less time saving state.** Settings are only written when they change, and job
  history keeps the 10 most recent runs per job in a compact form.
- **Microsoft Graph throttling is handled in one go**: the engine waits the time Graph asks for once and
  resends the throttled reads together.
- **Lookups are reused within and across runs**, such as each group's PIM policy id. Revokes and the drift
  check always use fresh data.

## v2.4.345 — Group policy safety brake always on, faster group policy updates

- **The mass-change safety brake covers PIM for Groups policies in every case,**
  so a large or weakening set of group policy changes is held for
  approval exactly like Entra role and Azure resource policies.
- **Group policy updates send only what changed**, which makes large policy alignments many times faster.
- **Opening Governance no longer slows down the Manager.** The drift check runs only when an admin clicks
  **Check for drift (slow)**.

## v2.4.344 — Home loads instantly

- **Opening Home no longer slows down everyone else.** The *Expiring access* and *Pending access reviews*
  tiles load only when an admin clicks **Load live data (slow)**.

## v2.4.343 — Fast, stable database access under load

- **The Manager no longer runs out of database connections.** All database calls share one connection
  pool, so a page load uses a handful of sessions instead of hundreds.
- **Database sign-in tokens refresh on time** under frequent use.
- **Home no longer freezes the Manager for other users**; the expiring-assignments tile reuses a recent
  result.

## v2.4.342 — PIM policies identical to v1

- **Moving from v1 changes no PIM policy.** The standard policy templates for Entra roles, Azure resource
  roles and PIM for Groups (member and owner) carry exactly v1's values. A standing check compares every
  rule with v1's definitions.
- **Upgrade note:** the PIM for Groups member activation maximum is back to 8 hours; earlier v2 builds
  used 1 day.

## v2.4.341 — Controlled updates, enforced group policies, MSP admin sync and on-premises AD admins

- **Updates are release-stage controlled end to end.** Each environment moves only to the version its
  release stage approves (customer environments default to the most conservative stage). The nightly
  updater checks the database schema before rolling and refuses to update when it cannot.
- **A Temporary Access Pass is issued to every cloud admin.** On-premises AD admins cannot hold one and use
  a password.
- **On-premises AD admins work as in v1.** They are created and kept up to date in Active Directory, in the
  organizational unit and with the names your naming settings produce. The initial password is emailed to
  the admin's office address (or manager) and never stored.
- **Remove rows revoke.** Marking a delegation for removal revokes it (eligible and active) and then
  removes the row. A removal that is held or fails keeps its row.
- **Group and Entra role policy changes have the same safety brake as Azure policies.**
- **Clearer permission errors** when a group policy cannot be read.
- **MSP: each admin says whether it is synced to managed tenants, and to which.** Only admins marked as
  MSP-managed are synced, optionally narrowed to tagged tenants. The Manager shows which mode the tenant
  runs in.
- **Faster runs** through batched group membership and policy reads and a single Azure role assignment
  query.
- **Everything is stored in the database**, including remaining settings, audit, scheduler state, tenant
  caches and mail templates.
- **Mail is sent as the environment's managed identity**, with the send right scoped to the sender mailbox.
- **Stored policy templates receive new settings automatically** without overwriting your changes.
- **Settings shows what each naming pattern produces.**

## v2.4.340 — A long run keeps its turn

- **Scheduled runs no longer overlap.** A run that took longer than its 15-minute turn (for example the
  first alignment of hundreds of group policies) could have the next run start alongside it. A run now
  renews its turn while it works, and stops making changes if another run has taken over.

## v2.4.339 — Both assignment types are kept unless you say otherwise

- **An assignment that exists as both eligible and active is no longer trimmed automatically.** 2.4.338
  removed the type your data did not name, which is common after years on v1. This is now off by default,
  as in v1. Changing a row from eligible to active (or back) still replaces the old type.
- **Upgrade note:** turn on the **Remove type leftovers** setting once you have reviewed what it would
  remove.

## v2.4.338 — Ready to replace v1: Azure resource PIM policies, full admin lifecycle, nothing stored in files

- **Azure resource PIM policies are managed** from your policy templates (activation and assignment
  durations, MFA and justification, notifications, approval). Partly configured policies are repaired rule
  by rule; approval that is already on is never removed.
- **A safety brake on policy changes.** A run that would change many policies at once, or weaken
  protection, changes nothing and shows the plan for an administrator to approve.
- **Group owner policies and complete notification settings** are managed for every directory role and
  managed group.
- **Disabled and revoked admins stay disabled**, with sign-in sessions revoked when revoked.
- **Offboarding runs on its own schedule**: disable, revoke sessions, remove access, notify, and delete
  after the retention period, resuming where an interrupted run stopped.
- **Removals and changes in your data are carried out**, including switching between eligible and active,
  duration changes and auto-extend. Bulk removals are held for review.
- **Admin accounts are created when due**, with name, job title, company and usage location kept in step.
- **Temporary Access Passes** respect a start date, are issued once, and follow your tenant's TAP policy.
- **Workload roles** (Defender, Intune, enterprise applications, Power BI, Power Platform, Dataverse,
  Business Central, Azure DevOps, Azure RBAC) listed in your data are applied, with exemptions.
- **Reminders, the daily summary and the tier report** contain real content.
- **Pending changes shows real names** for queued revokes and passes; entries can be discarded.
- **Jobs › Engine logs & errors** can approve a held policy change.
- **Audit times are correct on any server time zone.**
- **Upgrade note:** the Manager no longer reads or writes settings, access or template files and requires
  its database to start. Policy templates are kept in the database and upgraded automatically when
  unchanged.

## v2.4.337 — Saving an admin works, and Entra role policies are enforced

- **Entra role PIM policies are enforced**, and the policy job completes on every
  run.
- **Saving an admin no longer reports a failure for a save that worked**; two other save screens had the
  same fault.
- **The Manager column shows the manager**, not the office email.
- **The admin list no longer stalls**; the full mail check runs when you press **Check** on one admin.
- **Department list** explains when it is empty and loads properly.
- **Group tags no longer warn as badly named**, and placeholder Azure scopes can be removed from the check
  itself.

## v2.4.336 — Failed jobs say what to fix, and offer the fix

- **A failed engine job explains itself**, grouped by cause — for example assignments rejected because the
  Azure PIM policy allows a shorter duration, or rows still pointing at a template placeholder subscription.
- **Jobs › Engine logs & errors is its own page**, with every recent run, a failures filter, full logs,
  and a **Failing now** section showing each item the engine could not apply, why, what to do, and for how
  long.
- **One-click fixes, still reviewed.** Items offer *Remove this row* or *Make it Eligible*; the fix goes to
  **Pending changes** and nothing changes until an administrator commits it.
- **Entra role assignments made by the scheduled engine work again.**
- **Re-issuing a Temporary Access Pass from the queue delivers it** to the account owner's office email,
  and refuses before touching the existing pass if mail cannot be delivered.
- **Pending changes always lists the queue.**
- **Scheduled jobs run on their configured cadence**, and *Next run* matches it.
- **Checks you can trust.** Validation states a definite result or says it could not check; findings that
  can never be applied are errors.
- **Admin accounts:** office email is a clearly labelled field; *Forward mail* and *Department* are
  dropdowns; mailbox forwarding can be set (off by default).
- **Direct groups:** new **Project** and **Cross-org** types; Department and Process groups are created by
  the engine.
- **Admin names:** a configurable admin word ("Admin", "adm") keeps name validation strict.

## v2.4.335 — Queued changes are visible, and the admin screen no longer waits for everything

Includes the changes from 2.4.332 – 2.4.334.

- **Queued changes show a counter on Pending changes**, updated as soon as something is queued and within a
  minute for changes queued by other administrators.
- **One queue, one menu entry.** Three entries that led to the same list are now one.
- **Temporary Access Pass status is checked per admin** with **Check**, so the account list appears at once.
- **Edit sits on the admin's own row.**
- **A pass is mailed to the admin's forwarding address**; values that are not email
  addresses are refused.
- **The word "admin" in account names is configurable** (for example "adm").
- **A new direct group asks what type it is** — role, organisation, department, process or resource.

## v2.4.324 — Administrators can no longer be locked out; updates bring the database with them

- **Fixed: administrators could be refused as read-only users.** In environments set up the supported way,
  a valid permission list was processed twice and looked corrupt, so no one could be recognised at any
  level. The same fault denied delegated access profiles and confused the scheduler about its jobs. All are
  fixed; a genuinely damaged list is still refused.
- **When permissions cannot be read, the product says so** instead of moving on silently.
- **A job that had just run is no longer reported as overdue**; genuinely missed slots are still reported.
- **The delegation wizard no longer repeats its first panel down the page.**
- **Every check either has a working fix or explains what to do instead.** Five checks gained one-click
  repairs.
- **A successful update no longer reports itself as failed** over a final bookkeeping step.
- **Stored web links are checked after saving**, so one cut short on save is caught immediately.
- **Protection against data loss when a source fails.** Replacing all records of one kind with nothing is
  refused, with a count of what would have been removed. Deliberate clearing still works.
- **Messages no longer point at files that do not exist.**
- **Wizard fields help you fill them in**: domains in use, country lists, and short codes suggested from the
  scope or role you selected. New values can still be typed.
- **Updates bring the database with them.** The database is brought up to date first, never removes a
  column or its data on an unattended update, and the update stops if the database cannot be updated.
- **Update reporting.** Each environment reports one short record per nightly run (from/to version, what it
  did, duration, errors), without personal data or credentials, and reporting can never delay an update.
- **Approving a release is one change per group of environments**, and an environment that is too far
  behind is held back instead of jumping the gap.
- **Installing into an environment whose container registry is elsewhere** now grants and confirms the
  needed permission.
- **Access reviews with nothing to decide no longer count one outstanding decision**, so reviewers are no
  longer reminded about items that do not exist.

## v2.4.323 — An update that has to be undone can always be undone

- **Rollback no longer depends on records the platform may delete.** The update also records the version's
  contents, and rollback is confirmed against what is actually running.
- **A healthy update is no longer failed over a version-number mismatch**; the check asks whether the site
  runs exactly what was just deployed.
- **"Fix all auto-fixable errors" fixes all of them**, including assignments that point at an undefined
  administrative unit (remove the assignment, or define the unit). Anything that cannot be repaired is
  named.
- **Reliability:** two routines that shared a name were separated, so behaviour no longer depends
  on load order.

## v2.4.308 — Environments can build their own updates

- **An environment now produces its own new version.** It fetches the approved version's source and has its
  own container registry build it, then updates itself — no build machine or administrator needed.
- **No shared credential is needed.** Each environment is given a read-only link to one file.
- **Off until configured.** An environment without a source behaves exactly as before.
- **An environment that cannot fetch or build its approved version says so and stops** instead of reporting
  success.
- **The approved version is a single value**, the same in every environment of a group.

## v2.4.307 — Admins whose names differ only in capitalisation show their access

- **The Access board matches sign-in names and group names ignoring case**, for every kind of connection,
  as validation always did. A person could previously look as if they had no access.
- **A name that matches nothing is reported** instead of silently dropped.

## v2.4.306 — Importing your data no longer runs out of database connections

- **Imports write each file over one connection, in one transaction.** A file that fails is rolled back
  whole, so re-running is safe.
- **A failed file means a failed import**, naming every file that failed and how many imported.

## v2.4.305 — The nightly update updates every part of the environment

- **The updater discovers what is deployed** and updates every component running the same software, not
  only the management interface, scheduler and updater.
- **It leaves everything else alone**, including your own scheduled work in the same resource group, and
  reports skipped items with the reason.
- **A component left behind is a failed update**, named in the result.

## v2.4.304 — Reliability and test improvements

- Automated checks now cover every deployment script. No customer environment was affected.

## v2.4.303 — Automatic updates no longer undo each other overnight

- **Whatever builds a new version also marks it as the approved one**, after a clean run only, so the
  nightly update and the build step can no longer pull in opposite directions.
- **The approved-version marker is read back after it is written**; a failed save is reported immediately.
- **Installing the updater refuses a version too old to run it.**

## v2.4.302 — The nightly updater finds its own program files

- **Fixed: the updater looked for its shared code in the wrong folder** and stopped immediately. If the
  layout is ever unexpected, the message now names the missing folder.

## v2.4.301 — The update installer checks that the version exists

- **The installer checks the registry before creating anything**, for both the version it installs and the
  version it would upgrade to, and stops with a clear message if either is missing.

## v2.4.200 – v2.4.299 (summary)

### Installing into a new organisation (2.4.272 – 2.4.285)

- **A first installation can complete end to end.** The deployment creates the database and all of its
  tables before anything needs them, signs in to the database correctly, and restarts the web interface
  once its database exists.
- **Per-organisation settings.** Resource names, network range, subnet and region can be supplied instead
  of being derived from a fixed naming scheme.
- **Sign-in is required.** The installation puts Entra sign-in in front of the PIM Manager and verifies it.
  You can also name the people or groups who may sign in; assignment is only required after those
  assignments are confirmed, so no one is locked out.
- **The installation grants the Manager access to its own database and verifies it**, with an option for
  private database connections.
- **No unattended stalls.** Steps no longer wait for console input; missing inputs are reported by name up
  front.
- **Clear results.** Policy-blocked actions are summarised once; a missing permission is reported as
  missing instead of retried as a delay; the summary distinguishes checks that did not run from checks
  that passed.
- **Commands sent to Azure on Windows are no longer altered** by the Windows command processor.
- **Rollback keeps the scheduled engine on the same build as the interface**, and the update reports the
  version actually serving.
- **The Manager refuses to start on anything but its supported database.**

### Safer by default (2.4.253 – 2.4.271)

- **Access decisions fail closed.** If authorisation data cannot be read, access is refused; the highest role is
  decided only by the stored authorisation data; the emergency override is stored where the engine
  reads it.
- **The audit trail is kept in your database and names the person who acted.** Suppressions and exceptions
  are stored in the database too.
- **Failed scheduled jobs raise an alert.**
- **A configured identity that cannot be used is refused**, never replaced by another
  credential, for both directory and database connections. There is no hidden default local database.
- **Onboarding setup accepts certificates**; no client secret is required.
- **Managed tenants:** role reach can be reviewed and edited by role, and accounts a managed tenant's naming
  convention would not recognise are withheld and reported.

### A Manager that speaks your language (2.4.254 – 2.4.261)

- Plain menu names, roles picked from a list, display names with a user/group/application chip, and
  findings that offer the action that resolves them.
- Viewing and changing are separate: the delegation map is a map, and linking and revoking have their own
  place. Configuration lives in Settings.
- Job status is honest: a disabled job reports "disabled", not "failed", and a job a worker does not run is
  reported once, separately.
- A read-only sweep finds leftover test-style objects outside your naming filters, including their owners.
- Several causes of changes that could never be committed are fixed.

### Managed tenants and updates (2.4.245 – 2.4.252)

- **A managed tenant receives signed updates end to end**: it fetches and verifies the update, checks it is
  approved for its release stage, stores it and creates the accounts. Re-running changes nothing.
- **Control what is sent**: keep an admin local to one organisation, target specific tenants or tenant
  labels, and deny roles per relationship. Every exclusion is reported.
- **Upgrade note:** narrowing controls what is sent from now on; it does not withdraw access that was
  already delivered.
- **A fallback delivery address for Temporary Access Passes** can be configured.
- **Deployments verify that the scheduled update job can really run**, repair a broken one, and use the
  right credential type in containers.
- **Updates refuse to change your policy baseline by accident.** If the shipped policy templates changed,
  the update names them and proceeds only when you confirm.
- **The scheduled engine is updated together with the interface**, from the same image.
- **Multi-tenant fixes:** access tokens are cached per tenant;
  the active identity is restored after a multi-tenant pass; the directory snapshot
  is refreshed every run; a central admin can be resolved into a managed tenant.
- **Upgrade note:** if you run PIM Manager across more than one tenant from one host, or run the scheduler
  as a container (where overlapping runs were not detected), update to at least 2.4.246.
- **First deployments** retry briefly when an administrative unit created in the same run is not yet
  available.

### PIM policies (2.4.247 – 2.4.248)

- **Approval can be switched off again**, on directory roles and group policies.
- **Fixed: policies that stopped accepting changes.** The approval-required template named approver
  notification recipients, which made the directory reject every later change to that policy. The setting
  is removed and affected roles are unlocked automatically on the next run; the recipients that could not
  be preserved are named in the run output.
- **Activation notice recipients on approval roles** can be set again.
- **Standard templates leave the admin-eligibility rule empty**; activation still requires MFA and a
  justification.
- **Upgrade note:** if you use approval-required roles, update to at least 2.4.248.

### PIM Activator (2.4.230 – 2.4.240)

- **Activation progress reflects reality**: it finishes as soon as the activated role is active, and waits
  for nested roles to arrive or be removed.
- **"Show Roles" lists what a group really grants** across Entra ID and Azure, eligible and active.
- **Much faster load on high-latency hosts**, with fewer throttling errors.
- **Diagnostics no longer report expected permission limits as errors.**
- **Updating the extension can no longer de-list your Chrome or Edge profiles.**
- **Backend deployment** signs in interactively without Azure CLI or a certificate, and registers sign-in
  for both the released and test extension by default. It needs Cloud Application Administrator, plus
  Privileged Role Administrator to grant admin consent.
- Released extension builds 1.6.100 – 1.6.122.

### Manager, governance and engine foundations (2.4.200 – 2.4.230)

- **Six clear menus and a Home dashboard**; every Manager feature can be switched on or off in Settings.
- **Safer changes**: a backup before every commit, all-or-nothing commits with undo, second-person approval
  for sensitive changes, and an inline preview before each commit.
- **Delegation Map** gains search, a risk overlay (orphaned, stale, over-privileged), revoke from the map,
  and drill-down from an admin to their direct role groups.
- **Role Lookup** finds which roles grant an action, least privilege first, with compare and export.
- **Governance**: actionable access reviews, approval-gated offboarding and bulk revoke, full audit history
  with before/after and CSV export, an exemptions register, alerts, a fleet conformance matrix, a tier-impact
  report and a stale-admin sweep.
- **Operations**: job failure history and overdue detection; a Support page with a connectivity and
  permission self-check and a sanitised diagnostics bundle.
- **Mail templates are editable in the portal**, survive updates, and can be reset to default.
- **Admin account naming** uses a prefix by admin type (internal, external, guest) and a suffix by
  environment (cloud or on-premises AD).
- **PIM Activator** folds out the nested permission groups of an activated role group so each can be
  activated on its own.
- **New engine core**: REST-only (no Graph or Azure PowerShell modules), runs on Windows PowerShell 5.1,
  PowerShell 7, a VM or a Linux container, with delta and full modes. Removing live items not in the desired
  state requires an explicit prune, and an empty desired set is never pruned.
- **Scheduler and job runner** for containers or VMs, with per-area jobs and immediate processing of
  commits.
- **Azure SQL data store** with private endpoint and managed identity (no secrets), and a non-destructive
  migration from configuration files.
- **Hosted PIM Manager** available around the clock with Entra sign-in, plus a local break-glass console
  that signs the administrator in interactively against the same database.
- **Approver Matrix**: approval routing by workload, tier, level, plane and scope, with escalation through
  broader approvers and reusable roles such as CISO or IT manager.
- **Community (free) and Pro editions.**

## v2.4.100 – v2.4.199 (summary)

### Admin lifecycle and governance (2.4.152 – 2.4.159)

- **Date expressions** such as "first workday next month, 3 days earlier, at 08:00", with a live preview.
- **Scheduled admin creation** and **Temporary Access Pass windows** with a configurable lifetime; passes
  are created close to their start time.
- **Admin templates** (for example consultant, new employee next month) and **customizable mail
  templates**.
- **Policy templates** (default and approval-required) with automatic re-apply, and **approvals by group
  owners**, in parallel or serial with escalation.
- **Date-driven offboarding** (disable, revoke sessions, remove access, notify, delete after retention),
  **group retirement**, and **membership drift cleanup** in report or enforce mode.
- **Unified append-only audit**, and automatic addition of new columns to existing configuration.
- **Manager roles** Reader, Admin and SuperAdmin with server-side enforcement, a Governance tab, and an
  **emergency break-glass override** with automatic restore and owner notification.
- **Resource discovery** reports new Azure subscriptions and Entra roles.

### Delegated administration, data store and connectors (2.4.160 – 2.4.199)

- **Delegated portal administrators**, scoped by tier, level, service, Azure scope and capabilities.
- **Target-first permission wizard** that derives group name, tier, level and plane.
- **Azure auto-discovery** reconciles management groups, subscriptions and resource groups; a moved
  subscription is treated as a rename, not an orphan.
- **Change queue** with fast delta commits, alongside full reconciliation.
- **Guest invitations** for external admins, and owners can enable or disable their own consultants.
- **Automatic import of new role definitions** by policy.
- **SQL data store** (Azure SQL or SQL Server) with settings stored in the database, and optional
  **network-tiered access** (tier 0 managed only from a privileged access workstation).
- **Lifecycle calendar**: upcoming expirations, auto-renewal and escalating reminders.
- **Resource owners** can approve assignment requests and review existing assignments.
- **Workload connectors** for Entra roles, Defender XDR, Intune, Power BI and Fabric workspaces, Azure RBAC,
  enterprise application roles and Dataverse security roles.
- **Template versioning and conformance** (up to date, gap, exempt, drift), with exemptions that must expire.
- **Migrated data is brought to the current structure automatically**; the old tier column is replaced by
  an explicit **Purpose** (day-to-day or high-privilege admin), each with its own naming convention.
- **Licensing:** Core stays free and fully functional (including the SQL data store); Pro features unlock
  with an offline signed license file, and an expired license never breaks a tenant.
- **MSP**: multi-tenant rollout from a central registry with deployment rings; managed tenants pull and
  verify a signed baseline over a private endpoint, and local IT keeps full autonomy.
- **Mail redirect override** to watch all engine mail from one mailbox while testing.
- **PIM Activator 1.6.27**: an expired session (for example from Conditional Access session lifetime) signs
  you in again instead of showing an error.
- **Engine app registration setup** reuses a valid certificate, uses the machine certificate store by
  default, and can be re-run safely.

### PIM Manager (2.4.129 – 2.4.144)

- **One Manager for many tenants**, with fully separated data per tenant, a tenant switcher built for many
  instances, and per-tenant connections.
- **Much faster**: page load down from about 12 seconds to under one, and no more server freezes.
- **Delegation Map**: people, roles and org groups, capability bundles and permissions on one board. Click
  anything to see its full path in both directions, assign admins to groups and link bundles by clicking.
- **Role pickers load Entra roles and Azure RBAC role definitions from the tenant.**
- **Permission templates**: centrally maintained delegation packs with one-click import.
- **Deployment rings** for staged admin rollout across tenants; new admins default to test tenants only.
- **Workload delegation** to Defender XDR and Intune roles, applied by the engine (opt-in), with validation
  of workload rows.
- **Revoke tab** now lists PIM for Groups activations and handles large tenants.
- **The Manager runs fully offline**, with no external network requests.

### Engine fixes (2.4.114 – 2.4.128)

- **On-premises AD admin rows are provisioned** (they were silently skipped), routed to the right
  organizational unit by account naming convention, with group managed service account support. Passwords
  are never saved for accounts that failed to be created.
- **Administrative unit membership**: a single bad row no longer crashes the engine, and lookups that match
  nothing or several objects are skipped with a clear message.

### PIM Activator deployment (2.4.100 – 2.4.113, 2.4.145 – 2.4.151)

- **Intune deployment in one profile.** Conflicts with existing force-install policies are detected and
  skipped per browser, with the exact setting names printed; upload problems are retried and explained,
  including when Intune Administrator has not been activated.
- **Backend deployment** signs in through Microsoft Edge by default, checks your active roles, detects Graph
  SDK version conflicts, creates missing Microsoft service principals, and prints a troubleshooting banner.
- **Client deployment** discovers the tenant from Entra instead of reusing another tenant's catalog, and a
  manually entered single tenant wins over a managed catalog.
- **Extension updates** clear stale browser registrations safely.

## v2.4.0 – v2.4.99 (summary)

### PIM Activator browser extension

- **Turnkey setup** with a fixed extension identity, hosting on GitHub Pages (no Azure cost), Edge and
  Chrome support, and unattended deployment with an app-only identity (2.4.5 – 2.4.9).
- **My Access tab** with deactivate (single and bulk), role previews including nested groups, Azure RBAC
  roles, automatic token repair, a light theme, grouping into Entra, Azure and PIM for Groups, recently
  used groups first, and large performance improvements (2.4.10 – 2.4.37).
- **Extension 1.0.0** released for production use (2.4.43), followed by a multi-tenant picker and Intune
  rollout (2.4.44 – 2.4.50).
- **Default activation duration is 8 hours** (2.4.51); values pushed by managed configuration still win.
- **Upgrade note (2.4.52):** if you installed during 2.4.43 – 2.4.51 and the popup says "Not configured",
  re-run the Activator client deployment with the corrected extension id and restart Edge and Chrome.
- **Simpler deployment**: sensible defaults and admin consent granted by default (2.4.57 – 2.4.58).
- **Tenant catalog and header switcher** for admins who manage many tenants (1.6.0), with prefix shortcuts
  and Intune catalog push (2.4.88 – 2.4.94).
- **Fixed: devices stuck on old extension versions** because an extension settings policy was written in
  the wrong shape; unified Intune profile (2.4.98). The update helper no longer damages browser profiles
  (2.4.97).

### PIM Manager

- **Revoke tab** (2.4.2): bulk revoke active Entra role, Azure RBAC and PIM for Groups activations with a
  mandatory justification, confirmation and per-row results.
- **New look** (2.4.53).

### Engine

- **Performance** (2.4.0 – 2.4.1): cached group lookups, tenant-wide schedule preloads and Azure Resource
  Graph queries — an estimated 10 – 15 minutes saved per run at scale.
- **Four authentication methods** for launchers, one solution-wide configuration, and an admin consent
  helper (2.4.4, 2.4.7).
- **First run** copies missing configuration from the samples, and v1 configuration files are picked up
  automatically (2.4.56, 2.4.60).
- **Exchange Online** uses the high-privileged automation identity with its own certificate; certificates
  are preferred over secrets; propagation delays after creating a group are retried (2.4.62 – 2.4.68).
- **Upgrade note (2.4.68):** Exchange Online app-only access needs the **Exchange.ManageAsApp** application
  permission (not the V2 variant) and the Exchange Recipient Administrator role.
- **Critical fix (2.4.69):** the engine could create duplicate groups on every run when the group naming
  prefix did not match the tenant; the default prefix is now `PIM-`.
- **Upgrade note (2.4.69):** delete the empty duplicate groups created by earlier runs — of each pair with
  the same name, the newer one with no members.
- **Admin account patterns** accept a list, with Admin- and X-Admin defaults (2.4.70).
- **Engine fixes** (2.4.75): PIM policy rule updates that failed on every role, schedule preloads, date
  parsing, and a wrong "expires in 36159 days".
- Shorter, tagged log lines (2.4.72 – 2.4.73).

## v2.3.0 – v2.3.2 (summary)

- **Your configuration is your own from day one** (2.3.0): shipped baseline data files were removed and the
  samples carry generic examples.
- **Upgrade note (2.3.0):** if you still have the old shipped baseline files, rename them to your custom
  configuration files.
- **Faster runs** and clear warnings when Microsoft Graph reads fail silently (2.3.2).
- Updated README with the full feature catalog and a PIM Manager section (2.3.1).

## v2.2.0 – v2.2.1 (summary)

- **Optional admin metadata** such as company and notes, and a **role sponsor** column (2.2.0).
- **Per-role permission drill-down** in the PIM Manager (2.2.0).
- **Temporary Access Pass delivery** by email, Teams or Slack, with a scheduled start time using relative
  expressions such as "+2d 8:00" (2.2.0).
- Shipped baseline files carry generic data only (2.2.1).

## v2.1.0 – v2.1.7 (summary)

- **MSP variant** (2.1.0): MSP-owned admins come from a central source, and the MSP can centrally disable or
  revoke an admin — only for admins the customer's security officer has opted in with a code in their own
  Key Vault.
- **Mapper renamed to PIM Manager** (2.1.1). **Upgrade note:** update any shortcuts or scheduled tasks that
  started the old Mapper.
- **PIM Manager**: pre-flight validation with bulk Fix all, multi-step wizards, a tenant cache and dropdown
  pickers (2.1.2). **Upgrade note:** refresh the tenant lists once after updating.
- **Server-side filtering** of admins and groups by naming convention, and naming-aware wizards (2.1.3).
  **Upgrade note:** set your admin account and group patterns in the naming convention configuration;
  without them the engine warns and reads unfiltered.
- Hotfixes for naming convention loading, row removal feedback and an engine crash on empty dates
  (2.1.4 – 2.1.6).

## v2.0.0 — The PIM v2 toolkit

- **PIM Manager (then called Mapper)**: see and edit the delegation model as a graph or grid, with a diff
  before every commit.
- **PIM Activator**: an Edge extension for bulk activation of PIM for Groups memberships.
- **One-step engine app registration setup**.
- **Engine**: a unique random password per new account, optional
  Temporary Access Pass for new accounts, and reliable WhatIf mode.
- **Upgrade notes:** the engine identity needs the **UserAuthenticationMethod.ReadWrite.All** application
  permission to issue Temporary Access Passes; re-save your admin definitions to pick up the new pass
  columns; customer configuration files moved to the custom naming; the old initial password secret is
  no longer used.

## v1.0.0 – v1.0.2 (summary)

- **Solution restructure** (1.0.0): one folder per engine, launchers per task, a shared module, logging,
  separation of shipped and customer configuration, and naming and filter extension points.
- **Missing baseline data files now ship** (1.0.1).
- **Launcher path fixes** (1.0.2). **Upgrade note:** rename an existing launcher configuration file to its
  custom name.
