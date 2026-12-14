---
title: "MmSetAddressRangeModified"
ko: "주소 범위 수정됨 표시"
kind: function
summary: "MmSetAddressRangeModified 루틴은 시스템 캐시의 지정한 범위에서 현재 유효한 페이지를 수정된 것으로 표시한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmsetaddressrangemodified"
---

## 공식 설명

> The MmSetAddressRangeModified routine marks currently valid pages in the specified range of the system cache as modified.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | See Remarks section |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Address` | in | Address of the start of the range. |  |
| `Length` | in | Length of the range in bytes. |  |

## 반환값

MmSetAddressRangeModified returns TRUE if it marked at least one page in the range as modified, FALSE otherwise.

## 출처

- Microsoft Learn: [MmSetAddressRangeModified](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmsetaddressrangemodified)
