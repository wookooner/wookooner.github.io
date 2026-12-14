---
title: "KeExpandKernelStackAndCalloutEx"
ko: "커널 스택 확장 후 콜아웃 호출(확장)"
kind: function
summary: "KeExpandKernelStackAndCalloutEx에 대해 알아본다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[ntoskrnl.exe]]"
related: ["[[KeExpandKernelStackAndCallout]]", "[[PsTerminateSystemThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keexpandkernelstackandcalloutex"
---

## 공식 설명

> Learn more about: KeExpandKernelStackAndCalloutEx

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Callout` |  |  |  |
| `Size` |  |  |  |
| `Wait` |  |  |  |
| `Context` |  |  |  |
| `Parameter` |  |  |  |

## 반환값

KeExpandKernelStackAndCalloutEx returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [KeExpandKernelStackAndCalloutEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keexpandkernelstackandcalloutex)
