---
title: "MmIsDriverSuspectForVerifier"
ko: "Driver Verifier 대상 목록 여부"
kind: function
summary: "MmIsDriverSuspectForVerifier 루틴은 지정한 드라이버 객체가 나타내는 드라이버가 Driver Verifier로 검증하도록 선택된 드라이버 목록에 있는지 나타낸다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisdriversuspectforverifier"
---

## 공식 설명

> The MmIsDriverSuspectForVerifier routine indicates whether the driver represented by the specified driver object is in the list of drivers that are selected to be verified by Driver Verifier.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | A pointer to the driver object. |  |

## 반환값

MmIsDriverSuspectForVerifier returns TRUE if the driver is selected for verification.

## 출처

- Microsoft Learn: [MmIsDriverSuspectForVerifier](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmisdriversuspectforverifier)
