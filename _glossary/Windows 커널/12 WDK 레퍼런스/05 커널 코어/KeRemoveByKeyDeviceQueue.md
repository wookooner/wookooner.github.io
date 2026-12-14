---
title: "KeRemoveByKeyDeviceQueue"
ko: "정렬 키로 장치 큐 항목 제거"
kind: function
summary: "KeRemoveByKeyDeviceQueue 루틴은 정렬 키 값에 따라 선택한 항목을 지정한 장치 큐에서 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keremovebykeydevicequeue"
---

## 공식 설명

> The KeRemoveByKeyDeviceQueue routine removes an entry, selected according to a sort key value, from the specified device queue.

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
| `SortKey` | in | Specifies the key to be used when searching the DeviceQueue. |  |

## 반환값

KeRemoveByKeyDeviceQueue returns the device queue entry that was removed; returns NULL if the queue was empty.

## 출처

- Microsoft Learn: [KeRemoveByKeyDeviceQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keremovebykeydevicequeue)
