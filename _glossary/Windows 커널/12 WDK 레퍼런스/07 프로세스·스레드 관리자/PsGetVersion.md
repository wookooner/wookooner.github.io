---
title: "PsGetVersion"
ko: "OS 버전 정보 반환(폐기)"
kind: function
summary: "이 함수는 Windows XP 이후 버전에서는 더 이상 사용되지 않으며 대신 RtlGetVersion을 사용해야 하고, PsGetVersion은 호출자가 선택한 현재 NT 기반 운영체제 버전 정보를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psgetversion"
---

## 공식 설명

> This function is obsolete in Windows XP and later versions of the Windows operating system. Use RtlGetVersion instead.PsGetVersion returns caller-selected information about the current version of the NT-based operating system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MajorVersion` | out, optional |  |  |
| `MinorVersion` | out, optional |  |  |
| `BuildNumber` | out, optional |  |  |
| `CSDVersion` | out, optional |  |  |

## 출처

- Microsoft Learn: [PsGetVersion](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psgetversion)
