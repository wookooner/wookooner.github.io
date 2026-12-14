---
title: "RtlUnicodeStringToOemSize"
ko: "유니코드→OEM 문자열 크기"
kind: function
summary: "RtlUnicodeStringToOemSize 루틴은 주어진 유니코드 문자열이 OEM 문자열로 변환된 후의 크기를 바이트 단위로 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodestringtooemsize"
---

## 공식 설명

> The RtlUnicodeStringToOemSize routine determines the size, in bytes, that a given Unicode string will be after it is translated into an OEM string.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `STRING` |  |  |  |

## 출처

- Microsoft Learn: [RtlUnicodeStringToOemSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodestringtooemsize)
