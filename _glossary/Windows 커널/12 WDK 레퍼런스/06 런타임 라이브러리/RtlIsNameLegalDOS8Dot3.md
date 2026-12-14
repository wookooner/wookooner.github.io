---
title: "RtlIsNameLegalDOS8Dot3"
ko: "유효한 8.3 이름 확인"
kind: function
summary: "RtlIsNameLegalDOS8Dot3 루틴은 주어진 이름이 유효한 짧은(8.3) 파일 이름인지 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlisnamelegaldos8dot3"
---

## 공식 설명

> The RtlIsNameLegalDOS8Dot3 routine determines whether a given name represents a valid short (8.3) file name.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Name` | in | Pointer to a Unicode string containing the file name. |  |
| `OemName` | in, out | Pointer to an optional caller-allocated buffer that receives a counted OEM string corresponding to the Unicode string at Name. |  |
| `NameContainsSpaces` | out, optional | Pointer to an optional BOOLEAN value that receives TRUE if the string at Name contains embedded spaces, FALSE otherwise. |  |

## 반환값

RtlIsNameLegalDOS8Dot3 returns TRUE if the string at Name is a legal short (8.3) file name, FALSE otherwise.

## 출처

- Microsoft Learn: [RtlIsNameLegalDOS8Dot3](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlisnamelegaldos8dot3)
