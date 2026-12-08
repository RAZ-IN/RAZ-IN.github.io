# 🖥️ Asset Inventory Script (PowerShell)

Keeping an accurate IT asset register is hard when devices are spread across several stores. This script scans Windows PCs and POS terminals and saves the key details to a CSV file that opens in Excel.

## What it records
Computer name, manufacturer, model, **serial number**, Windows version and build, CPU, RAM, C: drive size and **free space**, IP and MAC address, last boot time, and scan date.

It also:
- **Warns about low disk space** (under 10 GB free), a common cause of slow or crashing POS software
- **Marks unreachable PCs** in the file, so you know which ones are offline instead of silently missing them
- **Appends** to the same CSV on each run, building up one register over time

## How to use it
Open PowerShell as administrator, then:

```powershell
# Scan this PC
.\Get-AssetInventory.ps1

# Scan several POS terminals into a shared register
.\Get-AssetInventory.ps1 -ComputerName POS-OUTLET1-01, POS-OUTLET1-02 -OutputPath D:\IT\Assets.csv
```

If Windows blocks the script, allow it for the current session only:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Example output
See [sample-output.csv](sample-output.csv) (made-up data). In this example, `POS-OUTLET1-02` would trigger a low-disk warning and `POS-OUTLET1-03` is marked unreachable.

## Skills shown
PowerShell · CIM/WMI · Windows administration · IT asset management
