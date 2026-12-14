---
title: "RtlFindUnicodePrefix"
ko: "유니코드 접두사 검색"
kind: function
summary: "RtlFindUnicodePrefix 루틴은 접두사 테이블에서 주어진 유니코드 파일 이름에 가장 잘 일치하는 항목을 검색한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfindunicodeprefix"
---

## 공식 설명

> The RtlFindUnicodePrefix routine searches for the best match for a given Unicode file name in a prefix table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PrefixTable` | in | Pointer to the prefix table. |  |
| `FullName` | in | Pointer to a Unicode string containing the full pathname for a file. |  |
| `CaseInsensitiveIndex` | in | Position in the file name and prefix strings at which the comparison is to become case-insensitive. |  |

## 반환값

RtlFindUnicodePrefix returns a pointer to the longest proper prefix found for the given string at FullName.

## 출처

- Microsoft Learn: [RtlFindUnicodePrefix](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfindunicodeprefix)
