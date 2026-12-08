# 🧾 POS & Network Troubleshooting Checklist

First-line checks for the most common faults in a retail store, ordered from quickest to slowest. Following the same steps every time fixes most problems in minutes, and when a vendor is needed, they get clear information straight away.

> **Golden rule:** first ask "Can the store still take payment?" If not, it's a **P1**: set up a workaround (another till, cash only) while you fix it.

## 1. Start here: how wide is the problem?
- [ ] **One till or all tills?** One till points to that device; all tills point to the network, server or a vendor outage.
- [ ] **One store or all stores?** All stores point to the central system or provider; check with the vendor.
- [ ] **Did anything change?** New update, moved equipment, cleaning, power cut.

## 2. POS terminal won't start or is frozen
- [ ] Check power cable and power strip; try another socket
- [ ] Hold power button 10 seconds, then restart
- [ ] If POS software won't open: restart the PC, then check free disk space (under 10 GB causes problems)
- [ ] Check the date and time are correct (wrong time breaks logins and payment connections)
- [ ] Still failing: note the exact error message and escalate to the POS vendor

## 3. Receipt printer not printing
- [ ] Paper loaded the right way up (thermal side facing the print head)
- [ ] Cover fully closed; no paper jam; status light not red
- [ ] USB/LAN cable secure at both ends
- [ ] Turn printer off and on, then print a self-test page (usually hold FEED while powering on)
- [ ] Self-test works but POS doesn't print: check the printer is selected in the POS settings / Windows printers
- [ ] Self-test fails: hardware fault, so swap with a spare and contact the vendor

## 4. Barcode scanner not scanning
- [ ] Scanner beeps and lights up when triggered? If not: check cable, try another USB port
- [ ] Test in Notepad: scan a barcode; if digits appear, the scanner is fine and the issue is in the POS
- [ ] Clean the scanner window
- [ ] Scans wrong characters: scanner settings were changed, so rescan the factory-reset and setup barcodes from the manual
- [ ] Workaround: type the barcode in manually

## 5. Card payment terminal errors
- [ ] Is the terminal showing "connected" / has signal?
- [ ] Restart the terminal (and its base, if it has one)
- [ ] Check its cable to the till or network
- [ ] Several terminals failing: check the network (section 6) and the payment provider's status
- [ ] Note the error code and transaction time, then call the payment provider
- [ ] Workaround: direct card payments to a working till

## 6. Network or internet down
- [ ] Check the router and switch lights: off means power, red/orange means a fault
- [ ] Check power adapters are firmly plugged in (a common cause after cleaning)
- [ ] Check network cables at the till, switch and router
- [ ] Ping test from a back-office PC:
  ```
  ping 192.168.10.1       (router: local network OK?)
  ping 8.8.8.8            (internet OK?)
  ping google.com         (DNS OK?)
  ```
- [ ] Router reachable but no internet: restart the router, then call the internet provider
- [ ] Only Wi-Fi devices affected: restart the access point; check it isn't overloaded or out of range
- [ ] Run `ipconfig /all` on the affected PC: an address starting with `169.254` means it isn't getting an IP from the router

## 7. Inventory / stock app errors
- [ ] Is it one user or everyone? One user often means an account or permission problem
- [ ] Log out and back in; check the password hasn't expired
- [ ] Check internet and server connection (section 6)
- [ ] Note the exact error, the screen, and what the user was doing; escalate to the app vendor with a screenshot

## 8. After the fix
- [ ] Test a real transaction (sale and print) with the store
- [ ] Log the incident using the [incident report template](../incident-report/incident-report-template.md)
- [ ] Add a follow-up action if it could happen again

## Skills shown
POS hardware · Peripherals · Network troubleshooting · Structured problem-solving
