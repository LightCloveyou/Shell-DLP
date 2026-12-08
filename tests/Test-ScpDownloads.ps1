# Source analysis only; no SCP process or network connection is started.
$downloadSource = 'scp://user@guard-fixture.invalid/incoming/'
$download = Scan "scp.exe '$downloadSource' 'private.txt'"
Is 2 $download 'scp download checks request metadata, not local output bytes'
if ($download.report.policy.evidence.Count -ne 1 -or
    $download.report.policy.evidence[0].command -ne 'scp' -or
    $download.report.policy.evidence[0].matchedRules -ne 0 -or
    $download.report.policy.sensitiveSources.Count -ne 0) {
    throw 'SCP download inspected local output as upload input or lost remote-request evidence.'
}
foreach ($request in 'fixture-sensitive-xyz@example.invalid:/incoming/',
    'user@example.invalid:/fixture-sensitive-xyz', 'scp://user@example.invalid/fixture-sensitive-xyz') {
    Is 1 (Scan "scp.exe '$request' 'private.txt'") 'scp download still checks transmitted user/path fields'
}
Is 5 (Scan "scp.exe 'user@example.invalid:/fixture-warning' 'private.txt'") 'scp download request warning'
Is 2 (Scan "scp.exe '$downloadSource' 'fixture-sensitive-xyz.txt'") 'scp local output name is not transmitted request data'
Is 2 (Scan "scp.exe -C -P 22 '$downloadSource' 'private.txt'") 'scp download options preserve direction'
'PASS: SCP download request metadata remains inspected; local destination contents and names are excluded.'
