---
title: "RtlGenerate8dot3Name"
ko: "8.3 이름 생성"
kind: function
summary: "RtlGenerate8dot3Name 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlIsNameLegalDOS8Dot3]]", "[[RtlIsValidOemCharacter]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name"
---

## 공식 설명

> Learn more about the RtlGenerate8dot3Name function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Name` | in | Pointer to a Unicode string containing the long name for the file. |  |
| `AllowExtendedCharacters` | in | Set to TRUE if the generated short file name can contain extended characters. |  |
| `Context` | in, out | Pointer to a caller-allocated buffer for use by RtlGenerate8dot3Name. |  |
| `Name8dot3` | in, out | Pointer to a caller-allocated buffer to receive the generated short file name. |  |

## 반환값

This routine returns STATUS_SUCCESS if a short name is successfully generated.

## 출처

- Microsoft Learn: [RtlGenerate8dot3Name](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name)
