---
title: "KeRemoveEntryDeviceQueue"
ko: "장치 큐에서 특정 항목 제거"
kind: function
summary: "KeRemoveEntryDeviceQueue 루틴은 지정한 항목이 장치 큐에 있는지 여부를 반환하고, 큐에 있었다면 장치 큐에서 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keremoveentrydevicequeue"
---

## 공식 설명

> The KeRemoveEntryDeviceQueue routine returns whether the specified entry is in the device queue and removes it, if it was queued, from the device queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceQueue` | in, out | Pointer to an initialized device queue object for which the caller provides the storage. |  |
| `DeviceQueueEntry` | in, out | Pointer to the entry to be removed from the specified DeviceQueue. |  |

## 반환값

If the DeviceQueueEntry is queued, it is removed and KeRemoveEntryDeviceQueue returns TRUE.

## 출처

- Microsoft Learn: [KeRemoveEntryDeviceQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keremoveentrydevicequeue)
