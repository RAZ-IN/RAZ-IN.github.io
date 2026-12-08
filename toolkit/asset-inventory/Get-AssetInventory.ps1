<#
.SYNOPSIS
    Collects hardware and software details from Windows PCs and saves them to a CSV asset register.

.DESCRIPTION
    For each computer, the script records: computer name, manufacturer, model, serial number,
    operating system and build, CPU, RAM, system disk size and free space, IP and MAC address,
    last boot time and the date of the scan.

    Run it on one PC, or point it at several PCs on the network (needs admin rights and
    WinRM/WMI access). Each run appends to the same CSV, so the file becomes your asset register.

.PARAMETER ComputerName
    One or more computer names. Defaults to the local computer.

.PARAMETER OutputPath
    The CSV file to write to. Defaults to AssetInventory.csv in the current folder.

.EXAMPLE
    .\Get-AssetInventory.ps1
    Records the local PC.

.EXAMPLE
    .\Get-AssetInventory.ps1 -ComputerName POS-OUTLET1-01, POS-OUTLET1-02 -OutputPath D:\IT\Assets.csv
    Records two POS terminals into a shared asset register.
#>

[CmdletBinding()]
param(
    [string[]]$ComputerName = $env:COMPUTERNAME,
    [string]$OutputPath = ".\AssetInventory.csv"
)

$results = foreach ($computer in $ComputerName) {
    Write-Host "Scanning $computer ..." -ForegroundColor Cyan
    try {
        $cim = @{ ComputerName = $computer; ErrorAction = 'Stop' }

        $system  = Get-CimInstance -ClassName Win32_ComputerSystem @cim
        $bios    = Get-CimInstance -ClassName Win32_BIOS @cim
        $os      = Get-CimInstance -ClassName Win32_OperatingSystem @cim
        $cpu     = Get-CimInstance -ClassName Win32_Processor @cim | Select-Object -First 1
        $disk    = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'" @cim
        $network = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" @cim |
                   Select-Object -First 1

        [PSCustomObject]@{
            ComputerName  = $system.Name
            Manufacturer  = $system.Manufacturer
            Model         = $system.Model
            SerialNumber  = $bios.SerialNumber
            OS            = $os.Caption
            OSBuild       = $os.BuildNumber
            CPU           = $cpu.Name.Trim()
            RAM_GB        = [math]::Round($system.TotalPhysicalMemory / 1GB, 1)
            Disk_C_GB     = [math]::Round($disk.Size / 1GB, 1)
            Free_C_GB     = [math]::Round($disk.FreeSpace / 1GB, 1)
            IPAddress     = ($network.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) -join ', '
            MACAddress    = $network.MACAddress
            LastBoot      = $os.LastBootUpTime
            ScanDate      = Get-Date -Format 'yyyy-MM-dd HH:mm'
            Status        = 'OK'
        }
    }
    catch {
        Write-Warning "Could not reach $computer : $($_.Exception.Message)"
        [PSCustomObject]@{
            ComputerName = $computer
            ScanDate     = Get-Date -Format 'yyyy-MM-dd HH:mm'
            Status       = "Unreachable: $($_.Exception.Message)"
        }
    }
}

# Warn about PCs that are running low on disk space (under 10 GB free)
$results | Where-Object { $_.Free_C_GB -and $_.Free_C_GB -lt 10 } | ForEach-Object {
    Write-Warning "$($_.ComputerName) has only $($_.Free_C_GB) GB free on C:"
}

$results | Export-Csv -Path $OutputPath -NoTypeInformation -Append -Force
Write-Host "Saved $(@($results).Count) record(s) to $OutputPath" -ForegroundColor Green
