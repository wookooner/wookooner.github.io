---
title: "KeInsertDeviceQueue"
ko: "장치 큐에 항목 삽입"
kind: function
summary: "KeInsertDeviceQueue 루틴은 지정한 장치 큐 객체의 스핀 락을 획득하고, 장치 큐가 busy 상태이면 지정한 항목을 큐에 넣는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinsertdevicequeue"
---

## 공식 설명

> The KeInsertDeviceQueue routine acquires the spin lock for the specified device queue object and, if the device queue is set to a busy state, queues the specified entry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceQueue` | in, out | Pointer to a control object of type device queue for which the caller provides the storage. |  |
| `DeviceQueueEntry` | in, out | Pointer to the device queue entry that is to be inserted. |  |

## 반환값

If the device queue is empty, FALSE is returned and the DeviceQueueEntry is not inserted in the device queue.

## 출처

- Microsoft Learn: [KeInsertDeviceQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinsertdevicequeue)
