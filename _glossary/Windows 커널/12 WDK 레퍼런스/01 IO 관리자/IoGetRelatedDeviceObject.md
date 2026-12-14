---
title: "IoGetRelatedDeviceObject"
ko: "파일 객체의 장치 객체 조회"
kind: function
summary: "IoGetRelatedDeviceObject 루틴은 파일 객체가 주어지면 해당하는 장치 객체에 대한 포인터를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetrelateddeviceobject"
---

## 공식 설명

> Given a file object, the IoGetRelatedDeviceObject routine returns a pointer to the corresponding device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to the file object. |  |

## 반환값

IoGetRelatedDeviceObject returns a pointer to the device object.

## 출처

- Microsoft Learn: [IoGetRelatedDeviceObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetrelateddeviceobject)
