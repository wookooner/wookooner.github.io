---
title: "IoGetDeviceAttachmentBaseRef"
ko: "스택 최하위 장치 객체 반환"
kind: function
summary: "IoGetDeviceAttachmentBaseRef 루틴은 파일 시스템 또는 장치 드라이버 스택에서 가장 낮은 수준의 장치 객체에 대한 포인터를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdeviceattachmentbaseref"
---

## 공식 설명

> The IoGetDeviceAttachmentBaseRef routine returns a pointer to the lowest-level device object in a file system or device driver stack.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 SP4 Update Rollup; Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | A pointer to a device object in the stack. |  |

## 반환값

IoGetDeviceAttachmentBaseRef returns a pointer to the device object at the bottom of the file system or device driver stack.

## 출처

- Microsoft Learn: [IoGetDeviceAttachmentBaseRef](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdeviceattachmentbaseref)
