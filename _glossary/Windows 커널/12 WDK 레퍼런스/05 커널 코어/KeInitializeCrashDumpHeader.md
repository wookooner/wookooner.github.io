---
title: "KeInitializeCrashDumpHeader"
ko: "크래시 덤프 헤더 정보 제공"
kind: function
summary: "KeInitializeCrashDumpHeader 루틴이 크래시 덤프 파일에 시스템이 필요로 하는 헤더 정보를 제공하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializecrashdumpheader"
---

## 공식 설명

> Learn how the KeInitializeCrashDumpHeader routine supplies the header information the system requires for a crash dump file.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Server 2003 with SP1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DumpType` | in | Specifies the type of dump file. |  |
| `Flags` | in | Specifies flags for the dump file. |  |
| `Buffer` | out | Pointer to the buffer that receives the header information. |  |
| `BufferSize` | in | Specifies the size in bytes of the buffer pointed to by Buffer. |  |
| `BufferNeeded` | out, optional | Optionally, a pointer to a variable that receives the size necessary to hold the complete header information. |  |

## 반환값

KeInitializeCrashDumpHeader returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [KeInitializeCrashDumpHeader](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializecrashdumpheader)
