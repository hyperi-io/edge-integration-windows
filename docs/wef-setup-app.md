# The WEF setup app

`wef\Start-HyperiWefSetup.ps1` opens a window over the WEF scripts. Each tab runs one script with the values filled in, and shows its output. Run it from an admin workstation, Windows 11 included, as a user who can create GPOs and administer the collectors. It needs the ActiveDirectory and GroupPolicy modules, and step 2 shows which are missing. A Linux collector's keytab needs `ktpass` as well.

Note: every tab that changes something has **Preview only** ticked when it opens. A preview shows what would change and changes nothing. Untick it to apply.

Note: the GPO tab creates the GPOs unlinked, two by default. Linking them to an OU is your change-board step, outside the app.

## Steps

1. Open an elevated Windows PowerShell on the admin workstation and run:

   ```powershell
   .\wef\Start-HyperiWefSetup.ps1
   ```

2. Choose the collector type. **Windows Server** sets up a Windows Event Collector. **EdgeStream Hub or other** sets up the Kerberos identity a Linux collector needs. The **This computer** line checks what the app needs here: red names a module to install, and its output gives the install command.

   ![Collector choice and prerequisites](images/setup-app/windows-header.png)

3. On **Windows collector**, tick the collector servers, or type their names. Pick the event level, see [Delivery and format](wef-events.md#delivery-and-format), and the ForwardedEvents log size. Leave **DNS server group** empty unless some DNS servers aren't domain controllers, see [DNS servers](wef-servers.md#dns-servers). To collect the hourly [TLS check](tls.md), tick the last switch on every run, as a run without it removes that subscription.

   ![Windows collector tab](images/setup-app/1-windows-windows-collector-fields.png)

4. Click **Run** with **Preview only** ticked, and read what would change on each server. Untick it and run again to apply.

   ![Windows collector output](images/setup-app/1-windows-windows-collector-output.png)

5. On **Group policy**, choose the collector. **Sets** shows the subscription manager value the client GPO will carry. Tick the domain controller switches if the GPOs will reach domain controllers. **Add a third GPO that reports each host's TLS settings hourly** creates the GPO for the TLS check, with its default profile. Where the first two GPOs exist, or for a profile of your own, [run the script](tls.md#install-it) instead.

   ![Group policy tab](images/setup-app/2-windows-group-policy-fields.png)

6. Run it. Red **Failed** lines name what the pre-flight checks found and how to fix it, and nothing is created until they pass.

   ![Group policy output](images/setup-app/2-windows-group-policy-output.png)

7. On **Flow test**, name a pilot host. `localhost` runs the test on this computer, for a workstation with WinRM off. Pick a host whose policy doesn't already name this collector. The test proves events reach the collector before any GPO is linked, then restores the pilot. It can take 20 minutes.

   ![Flow test tab](images/setup-app/3-windows-flow-test-fields.png)

8. On **Check**, pick **Before rollout** to check from here, **Windows collectors** to check the collectors, or **After rollout** on an endpoint the GPOs reached. Checks change nothing.

   ![Check tab](images/setup-app/4-windows-check-fields.png)

## A Linux collector

At step 2, choose **EdgeStream Hub or other**. The first tab becomes **Linux collector identity**: give the collector's FQDN, then preview and apply as in step 4. The app creates its AD account, SPNs and keytab for the collector's admin. Skip that tab for a collector that takes Kerberos inside HTTPS. It needs a password in place of the keytab, so [run the script](wef-sign-in.md#kerberos-inside-https) for it instead. Steps 5 and 6 are the same, with a choice of HTTPS. At step 7, tick **Stop after writing the marker** and search the collector's events for the marker. At step 8, **Windows collectors** doesn't apply.

![Linux collector identity tab](images/setup-app/5-linux-linux-collector-identity-fields.png)
