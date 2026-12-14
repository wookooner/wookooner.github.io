---
title: "IoAllocateDriverObjectExtension"
ko: "드라이버 객체 확장 할당"
kind: function
summary: "IoAllocateDriverObjectExtension 루틴은 드라이버 객체 확장이라 불리는 드라이버별 컨텍스트 영역을 할당하고 고유 식별자를 지정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatedriverobjectextension"
---

## 공식 설명

> The IoAllocateDriverObjectExtension routine allocates a per-driver context area, called a driver object extension, and assigns a unique identifier to it.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to a driver object to which the context area will be associated. |  |
| `ClientIdentificationAddress` | in | Specifies a unique identifier for the context area to be allocated. |  |
| `DriverObjectExtensionSize` | in | Specifies the length, in bytes, of the context area to be allocated. |  |
| `DriverObjectExtension` | out | Pointer to, on completion, the allocated context area. |  |

## 반환값

IoAllocateDriverObjectExtension returns one of the following NTSTATUS codes: Return code Description STATUS_SUCCESS Indicates that the routine allocated an extension of the requested size.

## 출처

- Microsoft Learn: [IoAllocateDriverObjectExtension](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatedriverobjectextension)
