---
title: "KeExpandKernelStackAndCallout"
ko: "커널 스택 확장 후 콜아웃 호출"
kind: function
summary: "KeExpandKernelStackAndCallout 루틴은 보장된 양의 스택 공간으로 루틴을 호출한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[ntoskrnl.exe]]"
related: ["[[KeExpandKernelStackAndCalloutEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keexpandkernelstackandcallout"
---

## 공식 설명

> The KeExpandKernelStackAndCallout routine calls a routine with a guaranteed amount of stack space.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Server 2003 on x64-based processors, and starting with Windows Vista on all processors. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Callout` | in | Pointer to an ExpandedStackCall routine. |  |
| `Parameter` | in, optional | Specifies the parameter to pass to the ExpandedStackCall routine. |  |
| `Size` | in | Specifies the number of bytes on the stack to provide to the ExpandedStackCall routine. |  |

## 반환값

Returns success if the stack allocation is successful and the callout has been called.

## 출처

- Microsoft Learn: [KeExpandKernelStackAndCallout](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keexpandkernelstackandcallout)
