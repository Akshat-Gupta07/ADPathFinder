# Setting Up an Isolated AD Lab for Testing

This project should be validated against a real domain controller before operational use.
Do this in an isolated lab, never against a production or third-party domain.

## Minimal lab (single DC, VirtualBox/Hyper-V/VMware)

1. Provision a Windows Server VM (2019+ recommended) **on an isolated/host-only virtual
   network** — not bridged to your real network.
2. Install Active Directory Domain Services, promote it to a new forest (e.g. `lab.local`).
3. Create the objects needed to exercise every detector:

   ```powershell
   # Kerberoastable account
   New-ADUser -Name "svc_sql" -SamAccountName svc_sql -Enabled $true `
       -AccountPassword (ConvertTo-SecureString "ChangeMe123!" -AsPlainText -Force)
   Set-ADUser svc_sql -ServicePrincipalNames @{Add="MSSQLSvc/sql01.lab.local:1433"}
   Add-ADGroupMember -Identity "Domain Admins" -Members svc_sql   # intentionally risky

   # AS-REP roastable account
   New-ADUser -Name "legacy_svc" -SamAccountName legacy_svc -Enabled $true `
       -AccountPassword (ConvertTo-SecureString "ChangeMe123!" -AsPlainText -Force)
   Set-ADAccountControl -Identity legacy_svc -DoesNotRequirePreAuth $true

   # Dangerous ACL: Help Desk group gets GenericAll over Domain Admins
   New-ADGroup -Name "Help Desk" -GroupScope Global -Path "OU=Groups,DC=lab,DC=local"
   $da = Get-ADGroup "Domain Admins"
   $hd = Get-ADGroup "Help Desk"
   $acl = Get-Acl "AD:\$($da.DistinguishedName)"
   $sid = New-Object System.Security.Principal.SecurityIdentifier $hd.SID
   $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
       $sid, "GenericAll", "Allow")
   $acl.AddAccessRule($rule)
   Set-Acl "AD:\$($da.DistinguishedName)" $acl

   # Unconstrained delegation on a non-DC computer
   New-ADComputer -Name "WEB01" -Enabled $true
   Set-ADComputer WEB01 -TrustedForDelegation $true

   # A read-only auditor account for ADPathFinder itself (domain user is sufficient)
   New-ADUser -Name "auditor" -SamAccountName auditor -Enabled $true `
       -AccountPassword (ConvertTo-SecureString "ChangeMe123!" -AsPlainText -Force)
   ```

4. From the ADPathFinder host (or a jump box with line-of-sight to the DC on 389/636):

   ```bash
   adpathfinder collect --domain lab.local --server <dc-ip> --username auditor --auth ldap \
       --output ./data/lab_domain.json
   adpathfinder analyze --input ./data/lab_domain.json
   adpathfinder paths --input ./data/lab_domain.json --source lowpriv --target "Domain Admins"
   ```

   Confirm the findings match what you deliberately configured above. Any mismatch is a bug
   to fix before trusting the tool against a real engagement target.

5. To enable the skipped live-lab pytest class, export:

   ```bash
   export ADPATHFINDER_LIVE_LAB_SERVER=<dc-ip>
   export ADPATHFINDER_LIVE_LAB_DOMAIN=lab.local
   export ADPATHFINDER_LIVE_LAB_USERNAME=auditor
   export ADPATHFINDER_LIVE_LAB_PASSWORD=ChangeMe123!
   pytest tests/integration/test_collection_pipeline.py -v
   ```

## Teardown

Destroy or snapshot-revert the lab VM after testing — it now contains intentionally
dangerous misconfigurations and should never be exposed to a real network.
