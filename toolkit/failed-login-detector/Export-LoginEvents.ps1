<#
.SYNOPSIS
    Exports Windows login events to a CSV file for detect_failed_logins.py.
.DESCRIPTION
    Reads event 4625 (failed login) and 4624 (successful login) from the
    Security log. It only reads the log. Run PowerShell as administrator.
.EXAMPLE
    .\Export-LoginEvents.ps1 -Hours 24 -OutputPath .\my-logins.csv
#>
param(
    [int]$Hours = 24,
    [string]$OutputPath = ".\my-logins.csv"
)

$filter = @{
    LogName   = 'Security'
    Id        = 4624, 4625
    StartTime = (Get-Date).AddHours(-$Hours)
}

Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | ForEach-Object {
    # The user and address are stored as named fields inside the event XML
    $fields = @{}
    foreach ($item in ([xml]$_.ToXml()).Event.EventData.Data) {
        $fields[$item.Name] = $item.'#text'
    }
    [pscustomobject]@{
        TimeCreated = $_.TimeCreated.ToString('s')
        EventId     = $_.Id
        User        = $fields['TargetUserName']
        SourceIP    = $fields['IpAddress']
    }
} | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8

Write-Host "Saved to $OutputPath"
