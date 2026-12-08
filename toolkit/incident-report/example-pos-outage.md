# Incident Report: Two POS tills cannot process card payments

*Example with made-up details.*

| Field | Details |
|---|---|
| **Incident ID** | INC-2026-041 |
| **Date & time reported** | Sat 14 Nov 2026, 11:20 |
| **Reported by** | Store supervisor, Outlet 2 |
| **Outlet / location** | Outlet 2 |
| **Affected system(s)** | POS tills 1 and 2, card payment terminals |
| **Priority** | **P1 Critical**: weekend peak, card payments failing on 2 of 3 tills |
| **Assigned to** | IT Support |
| **Status** | Closed |

## 1. What happened
Card payments on tills 1 and 2 failed with "Host connection error". Cash sales worked. Till 3 worked normally.

## 2. Business impact
- Tills affected: 2 of 3
- Could the store still trade? **Partly**: card payments only on till 3, causing long queues
- Downtime: 35 minutes

## 3. Timeline
| Time | Action |
|---|---|
| 11:20 | Incident reported by phone |
| 11:23 | Remote check: tills 1 and 2 had no internet, till 3 online |
| 11:25 | Store asked to direct card customers to till 3 (workaround) |
| 11:30 | Found tills 1 and 2 connect through the same small switch under the counter |
| 11:38 | Store staff confirmed switch lights were off; power adapter loose |
| 11:40 | Adapter reseated, switch powered on |
| 11:45 | Test card payments successful on both tills |
| 11:55 | Store confirmed normal trading |

## 4. Troubleshooting steps taken
1. Checked whether the problem was one till or many: two tills, so likely network, not the terminal.
2. Pinged the tills and the router from the back-office PC: router reachable, tills not.
3. Compared the network path: the two failing tills share one switch; till 3 connects directly to the router.
4. Guided staff by phone to check the switch: no lights, power adapter half out of the socket.

## 5. Root cause
The switch power adapter was knocked loose during cleaning under the counter.

## 6. Resolution
Adapter reseated and switch restarted. Workaround in the meantime: all card payments through till 3.

## 7. Vendor escalation
None needed.

## 8. Follow-up actions
- [x] Secure the switch adapter with a cable tie and label it "POS NETWORK – DO NOT UNPLUG"
- [x] Add "check switch lights" to the POS troubleshooting checklist
- [ ] Ask management about a small UPS for the counter switch and router

## 9. Sign-off
| | Name | Date |
|---|---|---|
| Resolved by | IT Support | 14 Nov 2026 |
| Confirmed by (store) | Store supervisor | 14 Nov 2026 |
