---
title: "IoDeleteDevice"
ko: "장치 객체 삭제"
kind: function
summary: "장치 객체를 시스템에서 제거한다. 예를 들어 실제 장치가 시스템에서 제거될 때 쓴다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodeletedevice"
---

## 공식 설명

> The IoDeleteDevice routine removes a device object from the system, for example, when the underlying device is removed from the system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object to be deleted. |  |

## 출처

- Microsoft Learn: [IoDeleteDevice](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodeletedevice)
