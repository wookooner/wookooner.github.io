---
title: "RtlCaptureStackBackTrace"
ko: "스택 역추적 캡처"
kind: function
summary: "RtlCaptureStackBackTrace 함수에 대해 설명한다."
defined_in: "ntifs.h · NtDll.dll (user mode); NtosKrnl.exe (kernel mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcapturestackbacktrace"
---

## 공식 설명

> Learn more about the RtlCaptureStackBackTrace function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib; OneCoreUAP.lib on Windows 10 · NtDll.dll (user mode); NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FramesToSkip` | in | Number of frames to skip from the start (current call point) of the back trace. |  |
| `FramesToCapture` | in | Number of frames to be captured. |  |
| `BackTrace` | out | Caller-allocated array in which pointers to the return addresses captured from the current stack trace are returned. |  |
| `BackTraceHash` | out, optional | Optional value that can be used to organize hash tables. |  |

## 반환값

The number of captured frames.

## 출처

- Microsoft Learn: [RtlCaptureStackBackTrace](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcapturestackbacktrace)
