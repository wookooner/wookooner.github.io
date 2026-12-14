---
title: "IoGetAttachedDevice"
ko: "연결된 장치 가져오기"
kind: function
summary: "IoGetAttachedDevice 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoGetAttachedDeviceReference]]", "[[ObDereferenceObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetattacheddevice"
---

## 공식 설명

> Learn more about the IoGetAttachedDevice function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | A pointer to the device object for which the topmost attached device is to be returned. |  |

## 반환값

IoGetAttachedDevice returns the highest-level device attached to the specified device.

## 출처

- Microsoft Learn: [IoGetAttachedDevice](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetattacheddevice)
