---
title: "IoCancelFileOpen"
ko: "파일 열기 취소"
kind: function
summary: "IoCancelFileOpen 루틴은 파일 시스템 필터 드라이버가 자신의 장치 스택에 있는 파일 시스템 드라이버가 연 파일을 닫는 데 사용할 수 있다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[IoCreateFile]]", "[[IoCreateFileEx]]", "[[IoCreateFileSpecifyDeviceObjectHint]]", "[[NtCreateFile]]", "[[NtOpenFile]]", "[[FILE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocancelfileopen"
---

## 공식 설명

> The IoCancelFileOpen routine can be used by a file system filter driver to close a file that has been opened by a file system driver in the filter driver's device stack.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available on Microsoft Windows 2000 and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the top of the device stack immediately below the filter driver's device object. |  |
| `FileObject` | in | Pointer to the file object for the file to be closed. |  |

## 출처

- Microsoft Learn: [IoCancelFileOpen](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocancelfileopen)
