---
title: "RtlGetEnabledExtendedFeatures"
ko: "활성 확장 프로세서 기능 조회"
kind: function
summary: "RtlGetEnabledExtendedFeatures 루틴은 시스템에서 활성화된 확장 프로세서 기능의 마스크를 반환한다."
defined_in: "ntddk.h · NtDll.dll (user mode); NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetenabledextendedfeatures"
---

## 공식 설명

> The RtlGetEnabledExtendedFeatures routine returns a mask of extended processor features that are enabled by the system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntdll.lib (user mode); NtosKrnl.lib (kernel mode); OneCoreUAP.lib on Windows 10 · NtDll.dll (user mode); NtosKrnl.exe (kernel mode) |
| 최소 지원 | Available in Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FeatureMask` | in | A 64-bit feature mask. |  |

## 반환값

RtlGetEnabledExtendedFeatures returns a 64-bitmask of enabled extended processor features.

## 출처

- Microsoft Learn: [RtlGetEnabledExtendedFeatures](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetenabledextendedfeatures)
