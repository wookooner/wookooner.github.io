---
title: "RtlAreBitsClear"
ko: "비트 범위 클리어 여부 확인"
kind: function
summary: "RtlAreBitsClear 루틴은 비트맵 변수 내 지정한 비트 범위가 모두 clear 상태인지 판단한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlarebitsclear"
---

## 공식 설명

> The RtlAreBitsClear routine determines whether a given range of bits within a bitmap variable is clear.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (See Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | A pointer to the RTL_BITMAP structure that describes the bitmap. |  |
| `StartingIndex` | in | Specifies the start of the bit range to be tested. |  |
| `Length` | in | Specifies how many bits to test. |  |

## 반환값

RtlAreBitsClear returns TRUE if Length consecutive bits beginning at StartingIndex are clear (that is, all the bits from StartingIndex to (StartingIndex + Length) -1).

## 출처

- Microsoft Learn: [RtlAreBitsClear](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlarebitsclear)
