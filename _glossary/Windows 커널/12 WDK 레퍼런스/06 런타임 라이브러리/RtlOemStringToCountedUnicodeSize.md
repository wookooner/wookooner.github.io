---
title: "RtlOemStringToCountedUnicodeSize"
ko: "OEM→카운티드 유니코드 크기"
kind: function
summary: "RtlOemStringToCountedUnicodeSize 루틴은 주어진 OEM 문자열이 카운티드 유니코드 문자열로 변환된 후의 크기를 바이트 단위로 판별한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemstringtocountedunicodesize"
---

## 공식 설명

> The RtlOemStringToCountedUnicodeSize routine determines the size, in bytes, that a given OEM string will be after it is translated into a counted Unicode string.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `STRING` |  |  |  |

## 출처

- Microsoft Learn: [RtlOemStringToCountedUnicodeSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemstringtocountedunicodesize)
