---
title: "KeInitializeDeviceQueue"
ko: "장치 큐 객체 초기화"
kind: function
summary: "KeInitializeDeviceQueue 루틴은 장치 큐 객체를 not-busy 상태로 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializedevicequeue"
---

## 공식 설명

> The KeInitializeDeviceQueue routine initializes a device queue object to a not-busy state.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceQueue` | out | Pointer to a device queue object for which the caller provides the storage. |  |

## 출처

- Microsoft Learn: [KeInitializeDeviceQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializedevicequeue)
