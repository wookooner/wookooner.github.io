---
title: "RtlCaptureContext"
ko: "컨텍스트 레코드 캡처"
kind: function
summary: "RtlCaptureContext 함수는 호출자의 컨텍스트에서 컨텍스트 레코드를 가져온다."
defined_in: "ntifs.h · NtDll.dll (user mode); NtosKrnl.exe (kernel mode)"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[CONTEXT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcapturecontext"
---

## 공식 설명

> The RtlCaptureContext function retrieves a context record in the context of the caller.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib; OneCoreUAP.lib on Windows 10 · NtDll.dll (user mode); NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ContextRecord` | out | A pointer to a CONTEXT structure. | [[CONTEXT]] |

## 반환값

This function does not return a value.

## 출처

- Microsoft Learn: [RtlCaptureContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcapturecontext)
