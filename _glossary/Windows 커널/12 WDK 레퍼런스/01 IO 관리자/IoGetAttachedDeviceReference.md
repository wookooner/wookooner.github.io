---
title: "IoGetAttachedDeviceReference"
ko: "최상위 장치 객체 참조 조회"
kind: function
summary: "wdm.h의 IoGetAttachedDeviceReference 루틴은 드라이버 스택에서 최상위 장치 객체에 대한 포인터를 반환하고 참조 카운트를 증가시킨다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetattacheddevicereference"
---

## 공식 설명

> The IoGetAttachedDeviceReference routine in wdm.h returns a pointer to the highest level device object in a driver stack and increments the reference count.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object for which the topmost attached device object is retrieved. |  |

## 반환값

IoGetAttachedDeviceReference returns a pointer to the highest level device object in a stack of attached device objects after incrementing the reference count on the object.

## 출처

- Microsoft Learn: [IoGetAttachedDeviceReference](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetattacheddevicereference)
