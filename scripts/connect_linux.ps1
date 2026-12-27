#requires -Version 5.1
# Open a loopback-only tunnel to a previously authenticated SSH host.
# A console restart does not stop the Warden services on Linux.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[a-zA-Z_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$')]
    [string]$Destination,
    [Parameter(Mandatory=$true)]
    [string]$IdentityFile,
    [ValidateRange(1,65535)]
    [int]$SshPort = 22,
    [ValidateRange(1024,65535)]
    [int]$Port = 57831
)
$ErrorActionPreference = 'Stop'
$key = Get-Item -LiteralPath $IdentityFile
if ($key.PSIsContainer -or $key.FullName -match '["\r\n]') { throw 'Expected a single SSH identity file' }
$ssh = Get-Command ssh.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
$client = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$Port)
$client.Server.ExclusiveAddressUse = $true
try { $client.Start() } finally { $client.Stop() }
$sshArgs = @('-F','none','-T','-N','-p',$SshPort,'-o','BatchMode=yes','-o','ConnectTimeout=8',
             '-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
             '-o','ForwardAgent=no','-o','ExitOnForwardFailure=yes','-o','ServerAliveInterval=30',
             '-o','ServerAliveCountMax=3','-i',('"' + $key.FullName + '"'),
             '-L',("127.0.0.1:{0}:127.0.0.1:{0}" -f $Port),$Destination)
$proc = Start-Process -FilePath $ssh.Source -ArgumentList $sshArgs -PassThru -WindowStyle Hidden
$endpoint = "http://127.0.0.1:$Port"
try {
    $ok = $false
    for ($attempt=0; $attempt -lt 25; $attempt++) {
        if ($proc.HasExited) { throw 'SSH exited. Verify the host key, account, SSH port and local port.' }
        try {
            $request = [Net.HttpWebRequest]::Create("$endpoint/api/health")
            $request.Proxy = $null
            $request.Timeout = 1500
            $request.AllowAutoRedirect = $false
            $response = $request.GetResponse()
            try {
                $reader = [IO.StreamReader]::new($response.GetResponseStream())
                try { $data = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
                $ok = $data.service -eq 'warden' -and $data.ok -eq $true
            } finally { $response.Dispose() }
            if ($ok -and -not $proc.HasExited) { break }
        } catch [Net.WebException] { }
        Start-Sleep -Milliseconds 400
    }
    if (-not $ok -or $proc.HasExited) { throw 'Warden did not answer through the new tunnel.' }
    [PSCustomObject]@{ Url = "$endpoint/#/ops"; ProcessId = $proc.Id;
                       StartedUtcTicks = $proc.StartTime.ToUniversalTime().Ticks; Version = $data.version }
} catch {
    if (-not $proc.HasExited) { $proc.Kill() }
    throw
}
