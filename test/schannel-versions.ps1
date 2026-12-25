# Which TLS versions Schannel uses for each pair of registry values, by real handshakes on this host.
$ErrorActionPreference = 'Stop'
$root = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
$cert = New-SelfSignedCertificate -DnsName 'localhost' -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm RSA -KeyLength 2048

Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
public static class Shake {
    public static string Try(X509Certificate2 cert, SslProtocols server, SslProtocols client) {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try {
            var accept = listener.AcceptTcpClientAsync();
            using var c = new TcpClient();
            c.Connect(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
            using var s = accept.Result;
            using var ss = new SslStream(s.GetStream());
            using var cs = new SslStream(c.GetStream(), false, (a, b, d, e) => true);
            var st = Task.Run(() => { try { ss.AuthenticateAsServer(cert, false, server, false); return "ok"; } catch (Exception e) { s.Close(); return "server: " + e.GetBaseException().Message; } });
            var ct = Task.Run(() => { try { cs.AuthenticateAsClient("localhost", null, client, false); return "ok"; } catch (Exception e) { c.Close(); return "client: " + e.GetBaseException().Message; } });
            if (!Task.WaitAll(new Task[] { st, ct }, 10000)) return "timeout";
            if (st.Result == "ok" && ct.Result == "ok") return cs.SslProtocol.ToString();
            return "refused (" + (st.Result != "ok" ? st.Result : ct.Result) + ")";
        } finally { listener.Stop(); }
    }
}
'@

$none = [Security.Authentication.SslProtocols]::None
"Windows $([Environment]::OSVersion.Version)"
foreach ($version in @{ Name = 'TLS 1.0'; Protocol = 'Tls' }, @{ Name = 'TLS 1.2'; Protocol = 'Tls12' }) {
    $only = [Security.Authentication.SslProtocols]$version.Protocol
    foreach ($role in 'Server', 'Client') {
        $path = "$root\$($version.Name)\$role"
        foreach ($enabled in $null, 0, 1) {
            foreach ($byDefault in $null, 0, 1) {
                if (Test-Path $path) { Remove-Item $path -Recurse }
                New-Item $path -Force | Out-Null
                if ($null -ne $enabled) { New-ItemProperty $path -Name Enabled -Value $enabled -PropertyType DWord | Out-Null }
                if ($null -ne $byDefault) { New-ItemProperty $path -Name DisabledByDefault -Value $byDefault -PropertyType DWord | Out-Null }
                # The side under test takes the system's defaults, then asks for this version by name. The other side has this version alone.
                $asDefault = if ($role -eq 'Server') { [Shake]::Try($cert, $none, $only) } else { [Shake]::Try($cert, $only, $none) }
                $asked = [Shake]::Try($cert, $only, $only)
                "RESULT $($version.Name) $role | Enabled=$(if ($null -eq $enabled) { '-' } else { $enabled }) DisabledByDefault=$(if ($null -eq $byDefault) { '-' } else { $byDefault }) | default: $asDefault | asked: $asked"
                Remove-Item $path -Recurse
            }
        }
    }
}
Remove-Item "Cert:\LocalMachine\My\$($cert.Thumbprint)"
