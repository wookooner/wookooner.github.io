---
title: "KeInsertByKeyDeviceQueue"
ko: "정렬 키로 장치 큐에 삽입"
kind: function
summary: "KeInsertByKeyDeviceQueue 루틴은 지정한 DeviceQueue의 스핀 락을 획득하고, 장치 큐가 busy 상태이면 지정한 정렬 키 값에 따라 항목을 큐에 넣는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinsertbykeydevicequeue"
---

## 공식 설명

> The KeInsertByKeyDeviceQueue routine acquires the spin lock for the specified DeviceQueue and queues an entry according to the specified sort-key value if the device queue is set to a busy state.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceQueue` | in, out | Pointer to a control object of the device queue type for which the caller provides the storage. |  |
| `DeviceQueueEntry` | in, out | Pointer to the device queue entry to be inserted into the device queue according to the specific key value. |  |
| `SortKey` | in | Specifies the sort-key value that determines the position in the device queue in which to insert the entry. |  |

## 반환값

If the device queue is empty, FALSE is returned, meaning the DeviceQueueEntry is not inserted in the device queue.

## 출처

- Microsoft Learn: [KeInsertByKeyDeviceQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinsertbykeydevicequeue)
