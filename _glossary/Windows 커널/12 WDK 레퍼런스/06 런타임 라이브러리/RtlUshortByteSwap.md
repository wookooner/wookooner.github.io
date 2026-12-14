---
title: "RtlUshortByteSwap"
ko: "USHORT 바이트 순서 반전"
kind: function
summary: "RtlUshortByteSwap 루틴은 16비트 부호 없는 정수 값의 두 바이트 순서를 뒤집는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlushortbyteswap"
---

## 공식 설명

> The RtlUshortByteSwap routine reverses the ordering of the two bytes in a 16-bit unsigned integer value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Source` | in | A USHORT value to convert to a byte-swapped version. |  |

## 반환값

The byte-swapped version of the input parameter value.

## 출처

- Microsoft Learn: [RtlUshortByteSwap](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlushortbyteswap)
