---
title: "RtlVerifyVersionInfo"
ko: "OS 버전 요구사항 검증"
kind: function
summary: "RtlVerifyVersionInfo 루틴은 지정한 운영 체제 버전 요구 사항 집합을 현재 실행 중인 운영 체제 버전의 해당 특성과 비교한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlGetVersion]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlverifyversioninfo"
---

## 공식 설명

> The RtlVerifyVersionInfo routine compares a specified set of operating system version requirements to the corresponding attributes of the currently running version of the operating system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VersionInfo` | in | Pointer to an RTL_OSVERSIONINFOEXW structure that specifies the operating system version requirements to compare to the corresponding attributes of the currently running version of the operating system. |  |
| `TypeMask` | in | Specifies which members of *VersionInfo* to compare with the corresponding attributes of the currently running version of the operating system. *TypeMask* is set to a logical OR of one or more of the following values.… |  |
| `ConditionMask` | in | Specifies how to compare each VersionInfo member. |  |

## 반환값

RtlVerifyVersionInfo returns one of the following status values: | Return code | Description | |---|---| | STATUS_SUCCESS | The specified version matches the currently running version of the operating system. | | STATUS_INVALID_PARAMETER | The input parameters are not valid. | |…

## 출처

- Microsoft Learn: [RtlVerifyVersionInfo](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlverifyversioninfo)
