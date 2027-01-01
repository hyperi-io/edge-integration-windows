# How hosts sign in to a collector

The client GPO's subscription manager value picks one of three ways:

| Sign-in | Value | Linux collector needs |
|---|---|---|
| Kerberos over HTTP | `http://`, port 5985 | A keytab |
| Kerberos inside HTTPS | `https://`, port 5986, no `IssuerCA` | A password and a server certificate |
| Client certificates | `https://`, port 5986, with `IssuerCA` | The hosts' CA and a server certificate |

`Install-HyperiWecServer.ps1` sets a Windows collector up for the first alone.

## Kerberos over HTTP

Domain hosts use Kerberos over HTTP by default and WinRM encrypts the traffic. The client GPO's value is `Server=http://<collector FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60`.

A Windows collector accepts it through its own computer account. A Linux collector needs an account and a keytab. The account allows AES-256 alone, so each host must allow it too. Make them in an elevated session:

```powershell
.\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -KeytabPath .\hosts-wec.keytab
```

Give the keytab to the collector's admin and delete your copy. Another run makes a new key and the collector then needs the new keytab.

The keytab holds `host/<collector FQDN>@<REALM>` alone. The collector must accept as that principal. Hosts ask for `http/` tickets and the same key decrypts them. In OpenWEC that is `service_principal_name = "host/wec.example.com@EXAMPLE.COM"`. An `http/` name stops it starting.

To take the account away, run it with `-Uninstall -CollectorFqdn wec.example.com`. It leaves an account it didn't make, and one with other service names, group memberships or delegation. It can't see another program that signs in with the same account, so check that first.

## Kerberos inside HTTPS

The client GPO's value is `Server=https://<collector FQDN>:5986/wsman/SubscriptionManager/WEC,Refresh=60`. With no `IssuerCA` in it, a host signs in with its computer account and needs no client certificate.

This is for a Linux collector, which makes its key from an account's password.

```powershell
.\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -PasswordFile .\wec.password
.\New-HyperiCollectorIdentity.ps1 -Check -CollectorFqdn wec.example.com
```

- Run it in an elevated session. It creates the account with `http/<collector FQDN>` alone and writes a random password to a new file only administrators can open. Copy that to the collector's secret store, then delete the file.
- It returns what the collector's admin types in: the realm, the account, the salt, the names, the hosts that may send (`Hosts`) and `CheckValue`, 8 hex digits of an HMAC-SHA384 under the key. A collector that shows the same digits was given the same password, realm and account. Keep the digits, as `-Check` can't show them again.
- Matching digits don't prove the salt. Active Directory can keep another one for an account that was renamed or has a userPrincipalName. `-Check` warns of both.

Moving a collector from a keytab stops its hosts signing in until it has the password. Run the script with `-Uninstall -CollectorFqdn <name>`, then with `-CollectorFqdn <name> -PasswordFile <file>`. Then give the collector the password.

### Change the password

The collector has to hold both passwords for a while, as a host keeps sending the ticket it has and a 401 doesn't make it ask for a new one.

1. Write a new password with `-Rotate -PasswordFile .\new.password`.
2. Give the collector the new password and keep the old one there. A host it turns away can go quiet until its subscription next changes.
3. Set it on the account with `-Rotate -Apply -PasswordFile .\new.password`, then delete the file.
4. Run `-Check -CollectorFqdn wec.example.com` until **Password copies** passes, which means every domain controller has the new one. If it warns that tickets last for ever or that their lifetime can't be read, keep the old password until every host has restarted.
5. Take the old password off the collector at the time that check gives. Hosts' tickets under it have run out by then.

## Client certificates

Hosts outside a domain sign in with a certificate, as does any host where the collector asks for one. The client GPO's value ends in the CA's thumbprint: `Server=https://<collector FQDN>:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=<CA thumbprint>`.

Your PKI issues the certificates. A Windows collector takes these steps by hand ([Microsoft](https://learn.microsoft.com/en-us/windows/win32/wec/setting-up-a-source-initiated-subscription)):

1. Give each host a machine certificate with Client Authentication from the CA. Duplicate the Computer template for it. Give Domain Computers and Domain Controllers Enroll and Autoenroll on the copy. Domain Computers doesn't include domain controllers. In certlm.msc, under the certificate's All Tasks, Manage Private Keys, give NETWORK SERVICE Read.
2. Give the collector a certificate for its FQDN with Server Authentication, an HTTPS listener on it, and an inbound firewall rule for TCP 5986.
3. Use a CA that issues to these hosts alone and a server that does nothing else, as this step lets anyone with a certificate from that CA sign in to WinRM as an administrator. Turn on certificate authentication (`Set-Item WSMan:\localhost\Service\Auth\Certificate $true`). Map the CA's certificates to a local account in Administrators (`New-Item WSMan:\localhost\ClientCertificate -Issuer <CA thumbprint> -Subject * -URI * -Credential <account>`).
4. Make each subscription accept certificates: `TransportName` HTTPS, and an `AllowedSourceNonDomainComputers` block listing the CA's thumbprint under `AllowedIssuerCAList` and the hosts' names under `AllowedSubjectList`, `*.example.com` for example.
5. Where an intermediate CA issues the host certificates, set `ClientAuthTrustMode` (DWORD) to 2 in `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL` on the collector.

## The collector's certificate and name

`Test-HyperiWefSetup.ps1 -Stage Preflight` with an HTTPS value reads the collector's certificate. It gives its name, key and days left, and anything wrong with it. Each host must trust it. A collector that turns away a computer with no client certificate can end the connection first. That gives a warning where the value has an `IssuerCA` and a failure where it has none.

Give the collector an A record, as a host may ask for a ticket to the name a CNAME points at. A load balancer's name needs its own SPNs. With a password, give `-CollectorFqdn` every name when you create the account, and add one later with `Set-ADUser hyperi-wec -ServicePrincipalNames @{ Add = 'http/<name>' }`. With a keytab, add `http/` and `host/` for it to the account with `setspn -S`.
