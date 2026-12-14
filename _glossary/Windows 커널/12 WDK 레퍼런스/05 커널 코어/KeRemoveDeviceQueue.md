---
title: "KeRemoveDeviceQueue"
ko: "장치 큐 맨 앞 항목 제거"
kind: function
summary: "KeRemoveDeviceQueue 루틴은 지정한 장치 큐의 맨 앞에서 항목을 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keremovedevicequeue"
---

## 공식 설명

> The KeRemoveDeviceQueue routine removes an entry from the head of a specified device queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceQueue` | in, out | Pointer to an initialized device queue object for which the caller provides the storage. |  |

## 반환값

If the device queue is empty but is set to a busy state, KeRemoveDeviceQueue returns NULL.

## 출처

- Microsoft Learn: [KeRemoveDeviceQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keremovedevicequeue)
